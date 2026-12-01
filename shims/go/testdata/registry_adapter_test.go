package c2sptlog

// This overlay executes public SDK APIs without changing the SDK checkout.
import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/lestrrat-go/jwx/v3/jwk"
)

type complianceRegistryConfig struct{ RegistryURL, API string }
type complianceRegistryReply struct {
	Status         int
	Body           json.RawMessage
	Headers        map[string]string
	TransportError bool
}
type complianceRegistryStep struct {
	Action, RegistryURL, API, LogReference, Evidence, Publication, SubmissionResponse string
	Confirmation                                                                      *bool
	ManagementStatus                                                                  int
	Replacement                                                                       bool
}
type complianceRegistryScript struct {
	Kind, Operation, Workflow, Evidence, SubmissionResponse, IdempotencyKey string
	Config                                                                  complianceRegistryConfig
	RegistrationInput                                                       map[string]any
	Reply, DetailReply                                                      complianceRegistryReply
	Wrapped, MissingTarget                                                  bool
	Repeats                                                                 int
	Steps                                                                   []complianceRegistryStep
}
type complianceRegistryKey struct {
	Kid, Seed, X string
	Public       json.RawMessage
}
type complianceRegistryEvidence struct {
	Policy, Checkpoint string
	EntityJWK          json.RawMessage
	Entries            []struct {
		Index        uint64
		Entry, Proof string
	}
}
type complianceRegistryFixtures struct {
	Domain, GovernanceID, LR, RegistryURL, PartialIssuance, PartialRotation, Issuance, Rotation, ES256Original string
	NowMS                                                                                                      int64
	Keys                                                                                                       []complianceRegistryKey
	Detail                                                                                                     json.RawMessage
	Evidence                                                                                                   map[string]complianceRegistryEvidence
}
type complianceRegistryRequest struct {
	RegistryCase     complianceRegistryScript
	RegistryFixtures complianceRegistryFixtures
}
type complianceRegistryAdapter struct {
	script                                                 complianceRegistryScript
	f                                                      complianceRegistryFixtures
	step                                                   complianceRegistryStep
	requests, nativeErrors, submissionKeys                 []string
	posts, savedEntries                                    [][]byte
	preparations, submissions, historyLoads                int
	issuance                                               *ManagedIssuanceState
	rotation                                               *ManagedKeyRotationState
	provider, entity                                       *complianceRegistryProvider
	blocked, allPostsMatch, activationDurableBeforeUnblock bool
	lastError                                              string
}

func complianceRegistryDecode(value string) []byte {
	data, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		panic(err)
	}
	return data
}
func complianceRegistryJSON(value any) []byte {
	data, err := json.Marshal(value)
	if err != nil {
		panic(err)
	}
	return data
}
func complianceRegistryClone[T any](value *T) *T {
	if value == nil {
		return nil
	}
	var result T
	if err := json.Unmarshal(complianceRegistryJSON(value), &result); err != nil {
		panic(err)
	}
	return &result
}
func (a *complianceRegistryAdapter) note(err error) {
	if err != nil {
		a.lastError = "native"
		a.nativeErrors = append(a.nativeErrors, err.Error())
	}
}
func (a *complianceRegistryAdapter) client(config complianceRegistryConfig) (*dnsid.HTTPRegistryClient, error) {
	return dnsid.NewRegistryClientWithOptions(config.RegistryURL, dnsid.WithRegistryAPI(dnsid.RegistryAPI(config.API)),
		dnsid.WithAuthToken("disposable-registry-token"), dnsid.WithRegistryHTTPClient(&http.Client{Transport: a}))
}
func (a *complianceRegistryAdapter) RoundTrip(req *http.Request) (*http.Response, error) {
	a.requests = append(a.requests, req.Method+" "+req.URL.Path)
	reply := a.script.Reply
	if a.script.Kind == "client" {
		if req.Method == "GET" && a.script.Operation == "register" && a.script.DetailReply.Status != 0 {
			reply = a.script.DetailReply
		}
	} else if strings.HasSuffix(req.URL.Path, "/prepare") {
		a.preparations++
		raw := a.f.PartialIssuance
		if a.script.Workflow == "rotation" {
			raw = a.f.PartialRotation
		}
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(bytes.NewReader(complianceRegistryDecode(raw))), Request: req}, nil
	} else if strings.HasSuffix(req.URL.Path, "/events") {
		a.submissions++
		a.submissionKeys = append(a.submissionKeys, req.Header.Get("Idempotency-Key"))
		body, err := io.ReadAll(req.Body)
		if err != nil {
			panic(err)
		}
		a.posts = append(a.posts, body)
		saved := []byte(nil)
		if a.issuance != nil {
			saved = a.issuance.EntryBytes
		}
		if a.rotation != nil {
			saved = a.rotation.EntryBytes
		}
		a.allPostsMatch = a.allPostsMatch && bytes.Equal(saved, body) && a.blocked
		outcome := a.step.SubmissionResponse
		if outcome == "" {
			outcome = a.script.SubmissionResponse
		}
		if outcome == "lost" {
			return nil, io.ErrUnexpectedEOF
		}
		if outcome == "wrong_state" {
			reply = complianceRegistryReply{Status: 409, Body: json.RawMessage(`{"error":"wrong_state","code":"wrong_state"}`)}
		} else {
			sum := sha256.Sum256(body)
			body := map[string]any{"state": "submitting", "entry_hash": hex.EncodeToString(sum[:])}
			status := 202
			if outcome == "accepted" {
				index := 0
				if a.script.Workflow == "rotation" {
					index = 1
				}
				body["state"], body["index"], body["lr"], body["key_id"] = "accepted", index, fmt.Sprintf("%s@%d", a.f.LR, index), a.f.Keys[index+1].Kid
				status = 200
			}
			reply = complianceRegistryReply{Status: status, Body: complianceRegistryJSON(body)}
		}
	} else {
		detail := map[string]any{}
		if err := json.Unmarshal(a.f.Detail, &detail); err != nil {
			panic(err)
		}
		if a.step.Replacement {
			detail["publication_config"].(map[string]any)["log_ref"] = strings.Split(a.f.LR, "#")[0] + "#IiIiIiIiIiIiIiIiIiIiIg"
		}
		status := a.step.ManagementStatus
		if status == 0 {
			status = 200
		}
		reply = complianceRegistryReply{Status: status, Body: complianceRegistryJSON(detail)}
	}
	if reply.TransportError {
		return nil, io.ErrUnexpectedEOF
	}
	if reply.Status == 0 {
		reply.Status = 404
	}
	if reply.Body == nil {
		reply.Body = json.RawMessage(`{"error":"fixture_error","code":"fixture_error"}`)
	}
	header := http.Header{"Content-Type": {"application/json"}}
	for key, value := range reply.Headers {
		header.Set(key, value)
	}
	return &http.Response{StatusCode: reply.Status, Header: header, Body: io.NopCloser(bytes.NewReader(reply.Body)), Request: req}, nil
}
func (a *complianceRegistryAdapter) basic(ctx context.Context) map[string]any {
	out := map[string]any{"ok": true}
	client, err := a.client(a.script.Config)
	if err == nil {
		domain := a.f.Domain
		switch a.script.Operation {
		case "detail":
			_, err = client.GetAgentStatus(ctx, domain)
		case "register":
			input := map[string]any{"name": "agent", "managed": true, "public_key": json.RawMessage(a.f.Keys[1].Public)}
			for key, value := range a.script.RegistrationInput {
				switch key {
				case "zoneId":
					key = "zone_id"
				case "governanceDomain":
					key = "governance_domain"
				case "rootDomain":
					key = "root_domain"
				}
				input[key] = value
			}
			var native dnsid.AgentRegistrationInput
			if e := json.Unmarshal(complianceRegistryJSON(input), &native); e != nil {
				panic(e)
			}
			_, err = client.RegisterAgent(ctx, &native, a.script.IdempotencyKey)
		case "live":
			_, err = client.CreateLiveAgent(ctx, &dnsid.LiveAgentRegistrationInput{Name: "agent", PublicKey: json.RawMessage(a.f.Keys[1].Public)}, "fixture-create")
		case "onboarding":
			_, err = client.GetOrganizationOnboarding(ctx)
		case "revoke":
			_, err = client.RevokeAgent(ctx, domain, &dnsid.RevokeAgentRequest{AgentID: domain, Reason: dnsid.RegistryRevocationReasonOwnerRequest})
		case "retire":
			_, err = client.RetireAgent(ctx, domain, &dnsid.RetireAgentRequest{AgentID: domain})
		case "cancel":
			_, err = client.CancelAgent(ctx, domain)
		case "unregister":
			err = client.UnregisterAgent(ctx, domain)
		case "publish_signature":
			_, err = client.PublishSignature(ctx, domain, "AA")
		default:
			panic("unknown registry operation " + a.script.Operation)
		}
	}
	a.note(err)
	var creation *dnsid.RegistrationError
	if errors.As(err, &creation) {
		out["creationKnown"] = creation.Creation != nil
		out["creationTarget"] = map[string]any{"registryUrl": creation.RegistryURL, "api": string(creation.RegistryAPI)}
	}
	out["requests"], out["lastError"] = a.requests, a.lastError
	if err != nil {
		out["message"] = err.Error()
	}
	return out
}
func (a *complianceRegistryAdapter) evidence() complianceRegistryEvidence {
	name := a.step.Evidence
	if name == "" {
		name = a.script.Evidence
	}
	key := "empty"
	if a.script.Workflow == "rotation" {
		key = "genesis"
	}
	switch name {
	case "invalid_checkpoint":
		key = "invalid"
	case "same_id_different_bytes":
		key = "alternate"
	case "included", "wrong_stream":
		key = "genesis"
		if a.script.Workflow == "rotation" {
			key = "rotation"
		}
	case "later_head":
		key = "rotation"
		if a.script.Workflow == "rotation" {
			key = "later"
		}
	}
	return a.f.Evidence[key]
}

type complianceRegistrySource struct{ adapter *complianceRegistryAdapter }

func (s complianceRegistrySource) GlobalCandidates() bool { return true }
func (s complianceRegistrySource) entries() []ProvenEntry {
	entries := []ProvenEntry{}
	for _, item := range s.adapter.evidence().Entries {
		entries = append(entries, ProvenEntry{Index: item.Index, Entry: complianceRegistryDecode(item.Entry), Proof: complianceRegistryDecode(item.Proof)})
	}
	return entries
}
func (s complianceRegistrySource) ReadEvent(_ context.Context, ref dnsidlog.LogRef) (ProvenEntry, error) {
	_, index, err := ParseFinalEventRef(ref)
	if err != nil {
		return ProvenEntry{}, err
	}
	for _, entry := range s.entries() {
		if entry.Index == index {
			return entry, nil
		}
	}
	return ProvenEntry{}, fmt.Errorf("fixture entry %d unavailable", index)
}
func (s complianceRegistrySource) RebuildHistory(context.Context, Reference, string) ([]ProvenEntry, error) {
	s.adapter.historyLoads++
	return s.entries(), nil
}
func (s complianceRegistrySource) RebuildCompleteHistory(context.Context, Reference, string) (CompleteHistoryResult, error) {
	s.adapter.historyLoads++
	raw := s.adapter.evidence()
	return CompleteHistoryResult{Entries: s.entries(), Checkpoint: []byte(raw.Checkpoint), CompleteThrough: uint64(len(raw.Entries)), CompletenessMode: "full-scan"}, nil
}
func (a *complianceRegistryAdapter) reader(lr string) *Client {
	policy, err := ParsePolicy([]byte(a.evidence().Policy))
	if err != nil {
		panic(err)
	}
	policy.Now = func() time.Time { return time.UnixMilli(a.f.NowMS) }
	policy.MaxCheckpointAge = time.Minute
	reader, err := New(lr, WithPolicy(policy), WithSource(complianceRegistrySource{a}), WithTrustedCheckpointStore(NewMemoryTrustedC2spCheckpointStore()))
	if err != nil {
		panic(err)
	}
	return reader
}
func (a *complianceRegistryAdapter) confirmation(ctx context.Context) map[string]any {
	lr, entry := a.f.LR, a.f.Issuance
	if a.script.Evidence == "wrong_stream" {
		lr = strings.Split(lr, "#")[0] + "#IiIiIiIiIiIiIiIiIiIiIg"
	}
	if a.script.Evidence == "same_id_different_bytes" {
		entry = a.f.ES256Original
	}
	confirmation := &ManagedSubmissionConfirmation{Client: a.reader(lr), Timeout: 100 * time.Millisecond, PollInterval: time.Hour}
	confirmed, repeated := false, 0
	for i := 0; i < a.script.Repeats; i++ {
		before := a.historyLoads
		result, err := confirmation.WaitForPreparedEvent(ctx, a.f.Domain, complianceRegistryDecode(entry))
		a.note(err)
		confirmed = result != nil && result.State == dnsid.SubmissionStateAccepted
		if i > 0 {
			repeated += a.historyLoads - before
		}
	}
	return map[string]any{"ok": true, "confirmed": confirmed, "lastError": a.lastError, "repeatedHistoryLoads": repeated}
}
func (a *complianceRegistryAdapter) CreateManagedIssuance(_ context.Context, state *ManagedIssuanceState) (*ManagedIssuanceState, error) {
	if a.issuance != nil {
		return complianceRegistryClone(a.issuance), nil
	}
	a.saveIssuance(state)
	return nil, nil
}
func (a *complianceRegistryAdapter) LoadManagedIssuance(context.Context, string) (*ManagedIssuanceState, error) {
	return complianceRegistryClone(a.issuance), nil
}
func (a *complianceRegistryAdapter) PersistManagedIssuance(_ context.Context, state *ManagedIssuanceState) error {
	a.saveIssuance(state)
	return nil
}
func (a *complianceRegistryAdapter) saveIssuance(state *ManagedIssuanceState) {
	a.issuance = complianceRegistryClone(state)
	if len(state.EntryBytes) > 0 {
		a.savedEntries = append(a.savedEntries, append([]byte(nil), state.EntryBytes...))
	}
}
func (a *complianceRegistryAdapter) saveRotation(_ context.Context, state *ManagedKeyRotationState) error {
	a.rotation = complianceRegistryClone(state)
	if len(state.EntryBytes) > 0 {
		a.savedEntries = append(a.savedEntries, append([]byte(nil), state.EntryBytes...))
	}
	return nil
}

type complianceRegistryWrapper struct {
	dnsid.RegistryPreparedEventClient
	missing bool
}

func (w complianceRegistryWrapper) RegistryTarget() dnsid.RegistryConfig {
	if w.missing {
		return dnsid.RegistryConfig{}
	}
	target, ok := any(w.RegistryPreparedEventClient).(interface{ RegistryTarget() dnsid.RegistryConfig })
	if !ok {
		return dnsid.RegistryConfig{}
	}
	return target.RegistryTarget()
}
func (a *complianceRegistryAdapter) workflow(ctx context.Context) map[string]any {
	a.provider = newComplianceRegistryProvider(a.f.Keys[1:])
	a.entity = newComplianceRegistryProvider(a.f.Keys[:1])
	snapshots, resumeRequests := []map[string]any{}, []int{}
	signedAfterBegin := 0
	for _, step := range a.script.Steps {
		a.step = step
		a.lastError = "none"
		before := len(a.requests)
		config := a.script.Config
		if step.RegistryURL != "" {
			config.RegistryURL = step.RegistryURL
		}
		if step.API != "" {
			config.API = step.API
		}
		concrete, err := a.client(config)
		if err == nil {
			var registry dnsid.RegistryPreparedEventClient = concrete
			if a.script.Wrapped {
				registry = complianceRegistryWrapper{registry, a.script.MissingTarget}
			}
			lr := a.f.LR
			if step.LogReference != "" {
				lr = step.LogReference
			}
			reader := a.reader(lr)
			confirmation := &ManagedSubmissionConfirmation{Client: reader, Registry: concrete, Timeout: 100 * time.Millisecond, PollInterval: time.Hour}
			if step.Confirmation != nil && !*step.Confirmation {
				confirmation = nil
			}
			if a.script.Workflow == "issuance" {
				entity := a.entity.JWK()
				activation := ManagedIssuanceActivationControllerFunc(func(_ context.Context, value bool) error { a.blocked = value; return nil })
				if step.Action == "begin" {
					_, err = BeginManagedIssuance(ctx, ManagedIssuanceOptions{Domain: a.f.Domain, GovernanceID: a.f.GovernanceID, Client: reader, EntityPublicKey: entity, KeyProvider: a.provider, RegistryClient: registry, IdempotencyKey: "fixture-operation", Store: a, ActivationControl: activation, Confirmation: confirmation})
				} else {
					_, err = ResumeManagedIssuance(ctx, ResumeManagedIssuanceOptions{Domain: a.f.Domain, Client: reader, EntityPublicKey: entity, KeyProvider: a.provider, RegistryClient: registry, Store: a, ActivationControl: activation, Confirmation: confirmation})
				}
			} else {
				signing := ApplicationSigningControllerFunc(func(_ context.Context, value bool) error {
					if !value {
						a.activationDurableBeforeUnblock = a.activationDurableBeforeUnblock && a.rotation != nil && a.rotation.Activated && a.rotation.Submission != nil && a.rotation.Submission.State == dnsid.SubmissionStateAccepted
					}
					a.blocked = value
					return nil
				})
				publication := complianceRegistryPublication{a, reader}
				store := ManagedKeyRotationStoreFunc(a.saveRotation)
				if step.Action == "begin" {
					_, err = RotateManagedOperationalKey(ctx, ManagedKeyRotationOptions{Domain: a.f.Domain, Client: reader, KeyProvider: a.provider, RegistryClient: registry, IdempotencyKey: "fixture-operation", Store: store, ApplicationSigning: signing, Publication: publication, Confirmation: confirmation})
				} else {
					_, err = ResumeManagedOperationalKeyRotation(ctx, ResumeManagedKeyRotationOptions{Rotation: complianceRegistryClone(a.rotation), KeyProvider: a.provider, RegistryClient: registry, Store: store, ApplicationSigning: signing, Publication: publication, Confirmation: confirmation})
				}
			}
		}
		a.note(err)
		if step.Action == "begin" {
			signedAfterBegin = a.provider.signCalls
		} else {
			resumeRequests = append(resumeRequests, len(a.requests)-before)
		}
		accepted, activated, persisted := false, false, false
		if a.issuance != nil {
			persisted = true
			accepted = a.issuance.Submission != nil && a.issuance.Submission.State == dnsid.SubmissionStateAccepted
		}
		if a.rotation != nil {
			persisted = true
			accepted = a.rotation.Submission != nil && a.rotation.Submission.State == dnsid.SubmissionStateAccepted
			activated = a.rotation.Activated
		}
		snapshots = append(snapshots, map[string]any{"persisted": persisted, "accepted": accepted, "activated": activated, "blocked": a.blocked})
	}
	same := func(values [][]byte) bool {
		for _, value := range values {
			if !bytes.Equal(values[0], value) {
				return false
			}
		}
		return true
	}
	return map[string]any{"ok": true, "snapshots": snapshots, "lastError": a.lastError, "nativeErrors": a.nativeErrors, "preparations": a.preparations, "submissions": a.submissions, "keyGenerations": a.provider.generations, "resumeRequests": resumeRequests, "submissionKeys": a.submissionKeys, "signedAgain": a.provider.signCalls != signedAfterBegin, "entryStable": same(a.savedEntries), "allPostsMatchSaved": a.allPostsMatch && same(a.posts), "activationDurableBeforeUnblock": a.activationDurableBeforeUnblock}
}

type complianceRegistryProvider struct {
	keys                   map[string]jwk.Key
	private                map[string]ed25519.PrivateKey
	active, next           string
	retired                map[string]bool
	generations, signCalls int
}

func newComplianceRegistryProvider(fixtures []complianceRegistryKey) *complianceRegistryProvider {
	p := &complianceRegistryProvider{keys: map[string]jwk.Key{}, private: map[string]ed25519.PrivateKey{}, retired: map[string]bool{}, active: fixtures[0].Kid, next: fixtures[len(fixtures)-1].Kid}
	for _, item := range fixtures {
		key, err := jwk.ParseKey(item.Public)
		if err != nil {
			panic(err)
		}
		p.keys[item.Kid] = key
		p.private[item.Kid] = ed25519.NewKeyFromSeed(complianceRegistryDecode(item.Seed))
	}
	return p
}
func (p *complianceRegistryProvider) JWK(kids ...string) jwk.Key {
	kid := p.active
	if len(kids) > 0 {
		kid = kids[0]
	}
	return p.keys[kid]
}
func (p *complianceRegistryProvider) ListKeyIds() []string {
	ids := []string{}
	for kid := range p.keys {
		if !p.retired[kid] {
			ids = append(ids, kid)
		}
	}
	return ids
}
func (p *complianceRegistryProvider) Sign(data []byte) (*dnsid.KeySignature, error) {
	return p.SignKey(p.active, data)
}
func (p *complianceRegistryProvider) SignKey(kid string, data []byte) (*dnsid.KeySignature, error) {
	p.signCalls++
	return &dnsid.KeySignature{Kid: kid, Alg: dnsid.JoseAlgEdDSA, Signature: ed25519.Sign(p.private[kid], data)}, nil
}
func (p *complianceRegistryProvider) GenerateKey(dnsid.JoseAlg) (string, error) {
	p.generations++
	return p.next, nil
}
func (p *complianceRegistryProvider) Activate(kid string) error  { p.active = kid; return nil }
func (p *complianceRegistryProvider) Supersede(kid string) error { p.retired[kid] = true; return nil }
func (p *complianceRegistryProvider) Purge(kid string) error     { delete(p.keys, kid); return nil }

type complianceRegistryDNS struct{ record string }

func (r complianceRegistryDNS) FetchTXT(_ context.Context, name string) ([]dnsid.TXTRecordRData, dnsid.DNSSECState, error) {
	if name != "_dnsid.agent.example" {
		panic("unexpected fixture DNS request " + name)
	}
	return []dnsid.TXTRecordRData{{Value: r.record, TTL: time.Minute}}, dnsid.DNSSECStateUnsigned, nil
}

type complianceRegistryHTTPS map[string]json.RawMessage

func (f complianceRegistryHTTPS) FetchJSON(_ context.Context, url string, _ dnsid.FetchOptions) (json.RawMessage, *tls.Certificate, error) {
	body, ok := f[url]
	if !ok {
		panic("unexpected fixture public request " + url)
	}
	return body, nil, nil
}

type complianceRegistryPublication struct {
	adapter *complianceRegistryAdapter
	reader  *Client
}

func (p complianceRegistryPublication) VerifyLocalPublication(ctx context.Context) (*dnsid.VerifiedDomain, error) {
	a := p.adapter
	publisher, err := dnsid.NewIdentityManager(dnsid.Config{Identity: &dnsid.IdentityConfig{Domain: a.f.Domain, GovernanceID: a.f.GovernanceID, LogRef: a.f.LR, EntityKeyURL: "https://example.test/ek", KeyURL: "https://agent.example/ku", StatusURL: "https://agent.example/su"}}, a.provider, dnsid.WithEntityKeyProvider(a.entity))
	if err != nil {
		panic(err)
	}
	record, err := publisher.CreateTXTRecord()
	if err != nil {
		panic(err)
	}
	key := 1
	if a.step.Publication == "new" {
		key = 2
	}
	fetcher := complianceRegistryHTTPS{"https://example.test/ek": complianceRegistryJSON(map[string]any{"keys": []json.RawMessage{a.f.Keys[0].Public}}), "https://agent.example/ku": complianceRegistryJSON(map[string]any{"keys": []json.RawMessage{a.f.Keys[key].Public}}), "https://agent.example/su": json.RawMessage(`{"state":"ACTIVE","lastTransitionAt":"2026-06-23T00:00:00Z"}`)}
	logs := dnsidlog.NewLogRegistry()
	if err := logs.Register(Method, func(string) dnsidlog.LogReader { return p.reader }); err != nil {
		panic(err)
	}
	verifier, err := dnsid.NewVerifier(dnsid.WithDNSResolver(complianceRegistryDNS{record.Serialize()}), dnsid.WithHTTPSFetcher(fetcher), dnsid.WithLogRegistry(logs))
	if err != nil {
		panic(err)
	}
	return verifier.RefreshDomain(ctx, a.f.Domain, dnsid.VerifyDomainOpts{})
}
func complianceRegistryRun(request complianceRegistryRequest) (result map[string]any) {
	defer func() {
		if value := recover(); value != nil {
			result = map[string]any{"ok": false, "error": "AdapterError", "message": fmt.Sprint(value)}
		}
	}()
	a := &complianceRegistryAdapter{script: request.RegistryCase, f: request.RegistryFixtures, requests: []string{}, nativeErrors: []string{}, blocked: request.RegistryCase.Workflow != "rotation", allPostsMatch: true, activationDurableBeforeUnblock: true, lastError: "none"}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	switch a.script.Kind {
	case "client":
		return a.basic(ctx)
	case "confirmation":
		return a.confirmation(ctx)
	case "workflow":
		return a.workflow(ctx)
	default:
		panic("unknown registry script kind")
	}
}
func TestComplianceRegistryAdapter(t *testing.T) {
	input := os.Getenv("DNSID_REGISTRY_INPUT")
	if input == "" {
		t.Skip("compliance bridge only")
	}
	data, err := os.ReadFile(input)
	if err != nil {
		t.Fatal(err)
	}
	var requests []complianceRegistryRequest
	if err := json.Unmarshal(data, &requests); err != nil {
		t.Fatal(err)
	}
	results := []map[string]any{}
	for _, request := range requests {
		results = append(results, complianceRegistryRun(request))
	}
	if err := os.WriteFile(os.Getenv("DNSID_REGISTRY_OUTPUT"), complianceRegistryJSON(results), 0600); err != nil {
		t.Fatal(err)
	}
}
