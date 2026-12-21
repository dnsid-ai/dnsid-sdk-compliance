package dnsid

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
)

type precedenceRequest struct {
	Identity    string `json:"identity"`
	Status      string `json:"status"`
	First       string `json:"first"`
	Operation   string `json:"operation"`
	Stop        string `json:"stop"`
	OlderWorker bool   `json:"olderWorker"`
}

type precedenceControl struct {
	req           precedenceRequest
	testing       atomic.Bool
	statusFetched atomic.Bool
	delivered     map[string]chan struct{}
	once          map[string]*sync.Once
	statusStarted chan struct{}
	statusOnce    sync.Once
	older         atomic.Bool
	olderStarted  chan struct{}
	olderRelease  chan struct{}
	cleanup       chan struct{}
}

func (c *precedenceControl) deliver(branch string) {
	c.once[branch].Do(func() { close(c.delivered[branch]) })
}

func (c *precedenceControl) gate(branch string) {
	if branch != c.req.First {
		select {
		case <-c.delivered[c.req.First]:
		case <-c.cleanup:
		}
	}
}

type precedenceFetcher struct {
	control *precedenceControl
	base    *coalescingHTTPSFetcher
	record  *TXTRecord
}

func (f *precedenceFetcher) FetchJSON(ctx context.Context, url string, opts FetchOptions) (json.RawMessage, *tls.Certificate, error) {
	c := f.control
	if !c.testing.Load() {
		if c.older.Load() && url == f.record.StatusURI {
			close(c.olderStarted)
			select {
			case <-c.olderRelease:
			case <-ctx.Done():
				return nil, nil, ctx.Err()
			}
		}
		return f.base.FetchJSON(ctx, url, opts)
	}
	if url == f.record.EntityKeyURI {
		if c.req.Identity == "ek-http-410" {
			return nil, nil, NewVerificationError(VerificationCodeHTTPError, false, "injected ek HTTP refusal", nil, WithHTTPStatus(410))
		}
		return f.base.FetchJSON(ctx, url, opts)
	}
	if url == f.record.StatusURI {
		c.statusFetched.Store(true)
		c.statusOnce.Do(func() { close(c.statusStarted) })
		c.gate("status")
		if c.req.Status == "blocked" {
			select {
			case <-ctx.Done():
				return nil, nil, ctx.Err()
			case <-c.cleanup:
				return nil, nil, context.Canceled
			}
		}
		c.deliver("status")
		if c.req.Status == "unavailable" {
			return nil, nil, errors.New("injected status outage")
		}
		data := map[string]any{"state": c.req.Status, "lastTransitionAt": time.Now().Add(-time.Second).UTC().Format(time.RFC3339Nano)}
		if c.req.Status == "REVOKED" {
			data["revocationReason"] = "keyCompromise"
		}
		if c.req.Status == "malformed" {
			delete(data, "lastTransitionAt")
		}
		if c.req.Status == "stale" {
			data["lastTransitionAt"] = time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)
		}
		raw, err := json.Marshal(data)
		return raw, nil, err
	}
	if url != f.record.KeyURI {
		return nil, nil, fmt.Errorf("unexpected URL %s", url)
	}
	if !strings.HasPrefix(c.req.Identity, "log-") && c.req.Identity != "key-age" {
		c.gate("identity")
		c.deliver("identity")
		// Already-acquired dependency failures remain observable even if a sibling
		// cancels while this controlled callback is delivering its result.
		if strings.HasPrefix(c.req.Identity, "http-") {
			status, err := strconv.Atoi(strings.TrimPrefix(c.req.Identity, "http-"))
			if err != nil {
				return nil, nil, err
			}
			return nil, nil, NewVerificationError(VerificationCodeHTTPError, status >= 500, "injected runtime HTTP refusal", nil, WithHTTPStatus(status))
		}
		switch c.req.Identity {
		case "timeout":
			// This is a transport-local timeout, not the invocation's context deadline.
			return nil, nil, os.ErrDeadlineExceeded
		case "tls":
			return nil, nil, errTLSPolicy
		case "policy":
			return nil, nil, errFetchPolicy
		case "invalid-keys":
			return json.RawMessage(`{"keys":[]}`), nil, nil
		}
	}
	return f.base.FetchJSON(ctx, url, opts)
}

type precedenceReader struct {
	coalescingLogReader
	control *precedenceControl
}

func (r *precedenceReader) VerifyBilateralBinding(ctx context.Context, input dnsidlog.BilateralBindingInput) (dnsidlog.BilateralBinding, error) {
	c := r.control
	if c.testing.Load() && strings.HasPrefix(c.req.Identity, "log-") {
		c.gate("identity")
		c.deliver("identity")
		return dnsidlog.BilateralBinding{}, NewVerificationError(VerificationCodeLogError, c.req.Identity == "log-unavailable", "injected log failure", nil)
	}
	return r.coalescingLogReader.VerifyBilateralBinding(ctx, input)
}

func (r *precedenceReader) KeyTimestamp(context.Context, string, string) (time.Time, error) {
	c := r.control
	if c.testing.Load() && c.req.Identity == "key-age" {
		c.gate("identity")
		c.deliver("identity")
		return time.Now().Add(-48 * time.Hour), nil
	}
	return time.Now(), nil
}

func runPrecedence(t *testing.T, req precedenceRequest) map[string]any {
	t.Helper()
	const domain = "agent.example.com"
	c := &precedenceControl{req: req, delivered: map[string]chan struct{}{"identity": make(chan struct{}), "status": make(chan struct{})},
		once: map[string]*sync.Once{"identity": {}, "status": {}}, statusStarted: make(chan struct{}), cleanup: make(chan struct{}),
		olderStarted: make(chan struct{}), olderRelease: make(chan struct{})}
	defer close(c.cleanup)
	operational, entity, master := GenerateES256KeyProvider(), GenerateES256KeyProvider(), GenerateES256KeyProvider()
	publisher, err := NewIdentityManager(Config{Identity: &IdentityConfig{
		Domain: domain, GovernanceID: domain, LogRef: "testlog:precedence", MaxKeyAge: "24h",
		StatusURL: "https://" + domain + "/status", KeyURL: "https://" + domain + "/ku", EntityKeyURL: "https://" + domain + "/ek",
	}}, operational, WithEntityKeyProvider(entity), WithMasterKeyProvider(master))
	if err != nil {
		t.Fatal(err)
	}
	record, err := publisher.CreateTXTRecord()
	if err != nil {
		t.Fatal(err)
	}
	entityKeySet := publisher.GetEntityKeySet()
	if entityKeySet == nil {
		t.Fatal("publisher entity key set is unavailable")
	}
	ek, err := json.Marshal(entityKeySet.Raw())
	if err != nil {
		t.Fatal(err)
	}
	ku, err := json.Marshal(mustJWKSet(t, operational.JWK()))
	if err != nil {
		t.Fatal(err)
	}
	base := &coalescingHTTPSFetcher{responses: map[string]json.RawMessage{
		record.EntityKeyURI: ek, record.KeyURI: ku, record.StatusURI: json.RawMessage(freshStatus()),
	}}
	dns := &coalescingDNSResolver{records: map[string][]TXTRecordRData{
		"_dnsid." + domain: {{Value: record.Serialize(), TTL: 5 * time.Minute}},
	}}
	registry := dnsidlog.NewLogRegistry()
	reader := &precedenceReader{control: c}
	if err := registry.Register("testlog", func(string) dnsidlog.LogReader { return reader }); err != nil {
		t.Fatal(err)
	}
	manager, err := NewVerifier(WithDNSResolver(dns), WithHTTPSFetcher(&precedenceFetcher{c, base, record}), WithLogRegistry(registry))
	if err != nil {
		t.Fatal(err)
	}
	manager.verification.StatusCheckInterval = time.Minute
	if req.Operation == "refresh" {
		if _, err := manager.VerifyDomain(context.Background(), domain); err != nil {
			return map[string]any{"ok": false, "error": "AdapterError", "message": "warm-up failed: " + err.Error()}
		}
	}
	if req.Identity == "signature" {
		// Alter a signed field without changing sg; parsing must still succeed.
		dns.records["_dnsid."+domain] = []TXTRecordRData{{Value: strings.Replace(record.Serialize(), "ka=24h", "ka=7d", 1), TTL: 5 * time.Minute}}
	}
	var olderResult chan error
	if req.OlderWorker {
		manager.verification.StatusCheckInterval = 0
		c.older.Store(true)
		olderResult = make(chan error, 1)
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_, err := manager.VerifyDomain(ctx, domain)
			olderResult <- err
		}()
		select {
		case <-c.olderStarted:
		case err := <-olderResult:
			return map[string]any{"ok": false, "error": "AdapterError", "message": fmt.Sprint("older worker did not fetch status: ", err)}
		}
	}
	c.testing.Store(true)
	timeout := 2500 * time.Millisecond
	if req.Stop == "deadline" {
		timeout = 500 * time.Millisecond
	}
	invokedAt := time.Now()
	var cancelledAt atomic.Int64
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if req.Stop == "cancel" {
		go func() {
			select {
			case <-c.delivered["identity"]:
			case <-c.cleanup:
				return
			}
			select {
			case <-c.statusStarted:
				cancelledAt.Store(time.Now().UnixNano())
				cancel()
			case <-c.cleanup:
			}
		}()
	}
	if req.Operation == "refresh" {
		_, err = manager.RefreshDomain(ctx, domain, VerifyDomainOpts{})
	} else {
		_, err = manager.VerifyDomain(ctx, domain)
	}
	if req.OlderWorker {
		close(c.olderRelease)
		<-olderResult
	}
	result := map[string]any{"ok": err == nil, "statusFetched": c.statusFetched.Load(), "cachedActive": manager.cache.get(domain, manager) != nil}
	if err == nil {
		return result
	}
	result["error"], result["agentState"], result["httpStatus"] = "VerificationError", nil, nil
	result["message"] = err.Error()
	result["withinBudget"] = time.Since(invokedAt) <= timeout+250*time.Millisecond
	if at := cancelledAt.Load(); at != 0 {
		result["withinBudget"] = time.Since(time.Unix(0, at)) <= 250*time.Millisecond
	}
	result["invocationEnded"] = ctx.Err() != nil
	result["callerCancelled"] = errors.Is(ctx.Err(), context.Canceled)
	select {
	case <-c.delivered["identity"]:
		result["identityDelivered"] = true
	default:
		result["identityDelivered"] = false
	}
	if errors.Is(err, context.Canceled) {
		result["code"], result["transient"] = "Cancelled", true
		return result
	}
	if errors.Is(err, context.DeadlineExceeded) {
		var classified *VerificationError
		if !errors.As(err, &classified) {
			result["code"], result["transient"] = "DeadlineExceeded", true
			return result
		}
	}
	var classified *VerificationError
	if !errors.As(err, &classified) {
		result["error"] = "AdapterError"
		return result
	}
	codes := map[VerificationCode]string{
		VerificationCodeHTTPError: "HTTPError", VerificationCodeJWKSUnavailable: "JWKSUnavailable",
		VerificationCodeStatusUnavailable: "StatusUnavailable", VerificationCodeTLSError: "TLSError",
		VerificationCodeFetchPolicyDenied: "FetchPolicyDenied", VerificationCodeRecordInvalid: "RecordInvalid",
		VerificationCodeSignatureInvalid: "SignatureInvalid", VerificationCodeKeyAgeExceeded: "KeyAgeExceeded",
		VerificationCodeLogError: "LogError", VerificationCodeStatusNotActive: "StatusNotActive",
	}
	result["code"], result["transient"] = codes[classified.Code()], classified.Transient()
	if classified.AgentState() != "" {
		result["agentState"] = classified.AgentState()
	}
	if classified.HTTPStatus() != 0 {
		result["httpStatus"] = classified.HTTPStatus()
	}
	return result
}

func TestComplianceVerificationPrecedence(t *testing.T) {
	raw, err := os.ReadFile(os.Getenv("DNSID_PRECEDENCE_INPUT"))
	if err != nil {
		t.Fatal(err)
	}
	var requests []precedenceRequest
	if err := json.Unmarshal(raw, &requests); err != nil {
		t.Fatal(err)
	}
	results := make([]map[string]any, 0, len(requests))
	for i, req := range requests {
		t.Run(fmt.Sprint(i), func(t *testing.T) { results = append(results, runPrecedence(t, req)) })
	}
	output, err := json.Marshal(results)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(os.Getenv("DNSID_PRECEDENCE_OUTPUT"), output, 0600); err != nil {
		t.Fatal(err)
	}
}
