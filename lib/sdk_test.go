package lib

import (
	"net"
	"testing"
	"time"
)

func TestSDKMergesDefaultScanOptions(t *testing.T) {
	sdk := New(&Options{
		Timeout:            5 * time.Second,
		ReadSize:           2048,
		DisableFingerprint: true,
		Protocol:           ScanProtocolTCP,
		VersionIntensity:   DefaultVersionIntensity,
	})

	if sdk.defaultScanOptions.Timeout != 5*time.Second {
		t.Fatalf("expected default timeout to be 5s, got %v", sdk.defaultScanOptions.Timeout)
	}
	if sdk.defaultScanOptions.ReadSize != 2048 {
		t.Fatalf("expected default read size to be 2048, got %d", sdk.defaultScanOptions.ReadSize)
	}
	if sdk.defaultScanOptions.Protocol != ScanProtocolTCP {
		t.Fatalf("expected default protocol to be tcp, got %q", sdk.defaultScanOptions.Protocol)
	}
	if !sdk.defaultScanOptions.DisableFingerprint {
		t.Fatal("expected disable fingerprint to be enabled")
	}
	if sdk.defaultScanOptions.VersionIntensity != DefaultVersionIntensity {
		t.Fatalf("expected default version intensity %d, got %d", DefaultVersionIntensity, sdk.defaultScanOptions.VersionIntensity)
	}
}

func TestSDKScanOptionsOverrideDefaults(t *testing.T) {
	sdk := New(&Options{
		Timeout:  5 * time.Second,
		ReadSize: 2048,
		Protocol: ScanProtocolTCP,
	})

	merged := sdk.defaultScanOptions
	override := &ScanOptions{
		Timeout:  10 * time.Second,
		ReadSize: 4096,
	}
	if override.Timeout > 0 {
		merged.Timeout = override.Timeout
	}
	if override.ReadSize > 0 {
		merged.ReadSize = override.ReadSize
	}

	if merged.Timeout != 10*time.Second {
		t.Fatalf("expected override timeout to be 10s, got %v", merged.Timeout)
	}
	if merged.ReadSize != 4096 {
		t.Fatalf("expected override read size to be 4096, got %d", merged.ReadSize)
	}
	if merged.Protocol != ScanProtocolTCP {
		t.Fatalf("expected protocol to stay tcp, got %q", merged.Protocol)
	}
}

func TestSDKVersionIntensityAppliesToScan(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen: %v", err)
	}
	defer listener.Close()

	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(100 * time.Millisecond))
				buf := make([]byte, 64)
				n, _ := c.Read(buf)
				if string(buf[:n]) == "JDWP-Handshake" {
					_, _ = c.Write([]byte("JDWP-Handshake"))
				}
			}(conn)
		}
	}()

	port := listener.Addr().(*net.TCPAddr).Port

	defaultSDK := New(nil)
	status, resp := defaultSDK.Scan("127.0.0.1", port, &ScanOptions{
		Timeout:  500 * time.Millisecond,
		Protocol: ScanProtocolTCP,
	})
	if status == Matched && resp != nil && resp.FingerPrint != nil && resp.FingerPrint.Service == "jdwp" {
		t.Fatalf("expected SDK default VersionIntensity to leave jdwp undiscovered on port %d, got %#v", port, resp)
	}

	sdkDefault := New(&Options{
		Timeout:          500 * time.Millisecond,
		Protocol:         ScanProtocolTCP,
		VersionIntensity: DefaultVersionIntensity,
	})
	status, resp = sdkDefault.Scan("127.0.0.1", port, nil)
	assertJdwpResult(t, status, resp, "SDK default version intensity")

	perCall := New(&Options{
		Timeout:  500 * time.Millisecond,
		Protocol: ScanProtocolTCP,
	})
	status, resp = perCall.Scan("127.0.0.1", port, &ScanOptions{
		VersionIntensity: DefaultVersionIntensity,
	})
	assertJdwpResult(t, status, resp, "per-call version intensity")
}

func assertJdwpResult(t *testing.T, status Status, resp *Response, context string) {
	t.Helper()
	if status != Matched {
		t.Fatalf("expected matched status from %s, got %v", context, status)
	}
	if resp == nil || resp.FingerPrint == nil {
		t.Fatalf("expected fingerprint response from %s, got %#v", context, resp)
	}
	if resp.FingerPrint.Service != "jdwp" {
		t.Fatalf("expected jdwp service from %s, got %q", context, resp.FingerPrint.Service)
	}
}
