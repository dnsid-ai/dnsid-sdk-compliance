// Command registryinterop runs harness/registry_interop.py's ordered operations
// against one live registry with dnsid-go and reports observed facts.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	"github.com/dnsid-ai/dnsid-go/jose"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
	"github.com/lestrrat-go/jwx/v3/jwk"
)

type request struct {
	Op                  string   `json:"op"`
	RegistryURL         string   `json:"registryUrl"`
	API                 *string  `json:"api"`
	EffectiveAPI        string   `json:"effectiveApi"`
	DNSServer           string   `json:"dnsServer"`
	CABundle            string   `json:"caBundle"`
	PrivateAddressHosts []string `json:"privateAddressHosts"`
	Policy              string   `json:"policy"`
	Token               string   `json:"token"`
	Name                string   `json:"name"`
	Domain              string   `json:"domain"`
	IdempotencyKey      string   `json:"idempotencyKey"`
	Until               string   `json:"until"`
	Legacy              bool     `json:"legacy"`
	MinEvents           int      `json:"minEvents"`
	Limit               int      `json:"limit"`
}

type result map[string]any

type agent struct {
	domain        string
	key           *dnsid.LocalKeyProvider
	registration  *dnsid.AgentRegistration
	entity        jwk.Key
	binding       *c2sptlog.Client
	manager       *dnsid.IdentityManager
	issuance      *c2sptlog.ManagedIssuanceState
	issuanceBytes []byte
	rotation      *c2sptlog.ManagedKeyRotationState
	rotationBytes []byte
	paused        bool
}

type shim struct {
	ctx       context.Context
	dir       string
	url       string
	token     string
	effective string
	transport dnsid.TransportConfig
	public    *http.Client
	policy    c2sptlog.Policy
	source    c2sptlog.Source
	registry  *dnsid.HTTPRegistryClient
	agents    map[string]*agent
}

func main() {
	var requests []request
	if err := json.NewDecoder(os.Stdin).Decode(&requests); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	dir, err := os.MkdirTemp("", "dnsid-registry-interop-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	defer os.RemoveAll(dir)
	s := &shim{ctx: context.Background(), dir: dir, agents: map[string]*agent{}}
	results := make([]result, 0, len(requests))
	for _, req := range requests {
		out, err := s.run(req)
		if err != nil {
			out = result{"ok": false, "error": fmt.Sprintf("%T", err), "message": err.Error(), "code": nil, "replaced": false}
			var apiErr *dnsid.RegistryAPIError
			if errors.As(err, &apiErr) && apiErr.Code != "" {
				out["code"] = apiErr.Code
			}
			out["replaced"] = apiErr != nil && apiErr.RegistrationReplaced
		} else {
			out["ok"] = true
		}
		results = append(results, out)
	}
	if err := json.NewEncoder(os.Stdout).Encode(results); err != nil {
		os.Exit(2)
	}
}

func (s *shim) run(req request) (result, error) {
	switch req.Op {
	case "registry_open":
		return s.open(req)
	case "registry_register":
		return s.register(req)
	case "registry_status":
		return s.status(req)
	case "registry_issue":
		return s.issue(req)
	case "registry_resume_issuance":
		return s.resumeIssuance(req)
	case "registry_publication":
		return s.publication(req)
	case "registry_rotate":
		return s.rotate(req)
	case "registry_resume_rotation":
		return s.resumeRotation(req)
	case "registry_history":
		return s.history(req)
	case "registry_retire", "registry_revoke", "registry_cancel":
		return s.lifecycle(req)
	case "registry_list":
		return s.list(req)
	case "registry_wrong_api":
		wrong := dnsid.RegistryAPIV2
		if s.effective == "v2" {
			wrong = dnsid.RegistryAPIV1
		}
		client, err := dnsid.NewRegistryClientWithOptions(s.url, dnsid.WithRegistryAPI(wrong), dnsid.WithAuthToken(s.token))
		if err != nil {
			return nil, err
		}
		_, err = client.ListAgents(s.ctx, nil)
		return result{}, err
	}
	return nil, fmt.Errorf("unknown op %q", req.Op)
}

func until[T any](ctx context.Context, action func() (T, bool, error)) (T, error) {
	deadline := time.Now().Add(60 * time.Second)
	for {
		value, done, err := action()
		if err != nil || done {
			return value, err
		}
		if time.Now().After(deadline) {
			return value, errors.New("timed out waiting for the registry")
		}
		select {
		case <-ctx.Done():
			return value, ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
}

func (s *shim) open(req request) (result, error) {
	s.url, s.token, s.effective = req.RegistryURL, req.Token, req.EffectiveAPI
	s.transport = dnsid.TransportConfig{DNSServer: req.DNSServer, CABundlePath: req.CABundle, PrivateAddressHosts: req.PrivateAddressHosts}
	var err error
	if s.public, err = dnsid.CreateDnsidHTTPClient(s.transport); err != nil {
		return nil, err
	}
	if s.policy, err = c2sptlog.ParsePolicy([]byte(req.Policy)); err != nil {
		return nil, err
	}
	if s.source, err = c2sptlog.NewScanSource(s.policy, c2sptlog.ScanSourceConfig{Transport: s.public.Transport}); err != nil {
		return nil, err
	}
	opts := []dnsid.RegistryClientOption{dnsid.WithAuthToken(s.token)}
	if req.API != nil {
		opts = append(opts, dnsid.WithRegistryAPI(dnsid.RegistryAPI(*req.API)))
	}
	s.registry, err = dnsid.NewRegistryClientWithOptions(s.url, opts...)
	return result{}, err
}

func (s *shim) agent(name string) (*agent, error) {
	a := s.agents[name]
	if a == nil || a.registration == nil {
		return nil, fmt.Errorf("no registration for %s", name)
	}
	return a, nil
}

func (s *shim) register(req request) (result, error) {
	a := s.agents[req.Name]
	if a == nil {
		key, err := dnsid.LoadOrCreateLocalKeyProvider(filepath.Join(s.dir, req.Name+".json"), dnsid.JoseAlgEdDSA)
		if err != nil {
			return nil, err
		}
		a = &agent{domain: req.Domain, key: key}
		s.agents[req.Name] = a
	}
	r, err := s.registry.RegisterAgent(s.ctx, &dnsid.AgentRegistrationInput{Domain: a.domain, Name: "registry interop " + req.Name, PublicKeyJWK: a.key.JWK()}, req.IdempotencyKey)
	if err != nil {
		return nil, err
	}
	a.registration = r
	return result{"id": r.ID, "domain": r.Domain, "registryApi": string(r.RegistryAPI), "registryUrl": r.RegistryURL,
		"logRefBound": r.PublicationConfig.LogRef != "" && bytes.HasSuffix([]byte(r.PublicationConfig.LogRef), []byte("#"+r.ID))}, nil
}

func (s *shim) status(req request) (result, error) {
	a := s.agents[req.Name]
	if a == nil {
		return nil, fmt.Errorf("unknown agent %s", req.Name)
	}
	r, err := until(s.ctx, func() (*dnsid.AgentRegistration, bool, error) {
		r, err := s.registry.GetRegistration(s.ctx, a.domain)
		var apiErr *dnsid.RegistryAPIError
		if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound && apiErr.Code == "not_found" {
			return nil, req.Until == "", nil
		}
		return r, err == nil && (req.Until == "" || r.RegistryStatus == req.Until), err
	})
	if err != nil {
		return nil, err
	}
	if r == nil {
		return result{"found": false}, nil
	}
	return result{"found": true, "id": r.ID, "status": r.RegistryStatus}, nil
}

func (s *shim) newBinding(logRef string) (*c2sptlog.Client, error) {
	return c2sptlog.New(logRef, c2sptlog.WithPolicy(s.policy), c2sptlog.WithSource(s.source), c2sptlog.WithTrustedCheckpointStore(c2sptlog.NewMemoryTrustedC2spCheckpointStore()))
}

// store keeps one managed issuance in memory, as JSON, like a durable store.
type store struct{ a *agent }

func clone[T any](v *T) (*T, error) {
	data, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var out T
	return &out, json.Unmarshal(data, &out)
}

func (st store) CreateManagedIssuance(_ context.Context, state *c2sptlog.ManagedIssuanceState) (*c2sptlog.ManagedIssuanceState, error) {
	if st.a.issuance != nil {
		return clone(st.a.issuance)
	}
	return nil, st.PersistManagedIssuance(context.Background(), state)
}

func (st store) LoadManagedIssuance(context.Context, string) (*c2sptlog.ManagedIssuanceState, error) {
	return clone(st.a.issuance)
}

func (st store) PersistManagedIssuance(_ context.Context, state *c2sptlog.ManagedIssuanceState) error {
	saved, err := clone(state)
	st.a.issuance = saved
	return err
}

var noActivation = c2sptlog.ManagedIssuanceActivationControllerFunc(func(context.Context, bool) error { return nil })

func (s *shim) issue(req request) (result, error) {
	a, err := s.agent(req.Name)
	if err != nil {
		return nil, err
	}
	p := a.registration.PublicationConfig
	response, err := s.public.Get(p.EntityKeyURL)
	if err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, 1<<16))
	response.Body.Close()
	if err != nil {
		return nil, err
	}
	keys, err := jwk.Parse(data)
	if err != nil {
		return nil, err
	}
	var ok bool
	if a.entity, ok = keys.Key(0); !ok {
		return nil, errors.New("no entity key")
	}
	if a.binding, err = s.newBinding(p.LogRef); err != nil {
		return nil, err
	}
	logs := dnsidlog.NewLogRegistry()
	if err := logs.Register(c2sptlog.Method, func(string) dnsidlog.LogReader { return a.binding }); err != nil {
		return nil, err
	}
	a.manager, err = dnsid.NewIdentityManager(dnsid.Config{
		Identity:  &dnsid.IdentityConfig{Domain: a.registration.Domain, GovernanceID: p.GovernanceID, PublishProfile: p.PublishProfile, KeyURL: p.KeyURL, EntityKeyURL: p.EntityKeyURL, LogRef: p.LogRef, StatusURL: p.StatusURL},
		Transport: s.transport,
	}, a.key, dnsid.WithLogRegistry(logs))
	if err != nil {
		return nil, err
	}
	_, err = c2sptlog.BeginManagedIssuance(s.ctx, c2sptlog.ManagedIssuanceOptions{Domain: a.registration.Domain, GovernanceID: p.GovernanceID, Client: a.binding,
		EntityPublicKey: a.entity, KeyProvider: a.key, RegistryClient: s.registry, IdempotencyKey: "issue-" + req.Name, Store: store{a}, ActivationControl: noActivation})
	if a.issuance == nil {
		return nil, err
	}
	a.issuanceBytes = a.issuance.EntryBytes
	return result{"threw": err != nil, "submission": submission(a.issuance.Submission), "activated": a.issuance.Complete}, nil
}

func submission(r *dnsid.SubmissionResult) any {
	if r == nil {
		return nil
	}
	return string(r.State)
}

func (s *shim) resumeIssuance(req request) (result, error) {
	a, err := s.agent(req.Name)
	if err != nil {
		return nil, err
	}
	if req.Legacy {
		a.issuance.RegistryTarget = dnsid.RegistryConfig{}
	}
	state, err := until(s.ctx, func() (*c2sptlog.ManagedIssuanceState, bool, error) {
		state, err := c2sptlog.ResumeManagedIssuance(s.ctx, c2sptlog.ResumeManagedIssuanceOptions{Domain: a.registration.Domain, Client: a.binding,
			EntityPublicKey: a.entity, KeyProvider: a.key, RegistryClient: s.registry, Store: store{a}, ActivationControl: noActivation})
		return state, err == nil && state.Submission != nil && state.Submission.State == dnsid.SubmissionStateAccepted, err
	})
	if err != nil {
		return nil, err
	}
	return result{"accepted": true, "sameBytes": bytes.Equal(state.EntryBytes, a.issuanceBytes), "registryApi": string(state.RegistryTarget.API)}, nil
}

func (s *shim) publication(req request) (result, error) {
	a, err := s.agent(req.Name)
	if err != nil {
		return nil, err
	}
	// CoreDNS reloads zone files after the registry reports publication.
	// Keep the last failure so a timeout reports why publication never verified.
	var lastErr error
	verified, err := until(s.ctx, func() (*dnsid.VerifiedDomain, bool, error) {
		if _, err := a.manager.AwaitRegistryManagedPublication(s.ctx, s.registry, &dnsid.WaitForStatusOptions{PollInterval: 500 * time.Millisecond, Timeout: 60 * time.Second}); err != nil {
			lastErr = fmt.Errorf("await registry publication: %w", err)
			return nil, false, nil
		}
		verified, err := a.manager.VerifyLocalPublication(s.ctx)
		if err != nil {
			lastErr = fmt.Errorf("verify local publication: %w", err)
		}
		return verified, err == nil, nil
	})
	if err != nil {
		if lastErr != nil {
			return nil, fmt.Errorf("%w; last error: %w", err, lastErr)
		}
		return nil, err
	}
	if !a.issuance.Complete {
		if _, err := c2sptlog.CompleteManagedIssuance(s.ctx, a.registration.Domain, store{a}, noActivation); err != nil {
			return nil, err
		}
	}
	profile := jose.NewFromIdentityManager(a.manager, a.key, jose.Config{})
	compact, err := profile.CreateJWS([]byte("registry interop"))
	if err != nil {
		return nil, err
	}
	payload, _, err := profile.VerifyJWS(s.ctx, compact)
	if err != nil {
		return nil, err
	}
	current, err := s.registry.GetRegistration(s.ctx, a.registration.Domain)
	if err != nil {
		return nil, err
	}
	return result{"status": current.RegistryStatus, "logRefMatches": verified.Record().LogRef == a.registration.PublicationConfig.LogRef,
		"jwsVerified": string(payload) == "registry interop"}, nil
}

func (s *shim) rotationOptions(a *agent) (c2sptlog.ManagedKeyRotationStore, c2sptlog.ApplicationSigningController) {
	return c2sptlog.ManagedKeyRotationStoreFunc(func(_ context.Context, state *c2sptlog.ManagedKeyRotationState) error {
			saved, err := clone(state)
			a.rotation = saved
			return err
		}), c2sptlog.ApplicationSigningControllerFunc(func(_ context.Context, paused bool) error {
			a.paused = paused
			return nil
		})
}

func kid(key *dnsid.LocalKeyProvider) string {
	id, _ := key.JWK().KeyID()
	return id
}

func (s *shim) rotate(req request) (result, error) {
	a, err := s.agent(req.Name)
	if err != nil {
		return nil, err
	}
	rotationStore, signing := s.rotationOptions(a)
	_, err = c2sptlog.RotateManagedOperationalKey(s.ctx, c2sptlog.ManagedKeyRotationOptions{Domain: a.registration.Domain, Client: a.binding, KeyProvider: a.key,
		RegistryClient: s.registry, IdempotencyKey: "rotate-" + req.Name, Store: rotationStore, ApplicationSigning: signing, Publication: a.manager})
	if a.rotation == nil {
		return nil, err
	}
	a.rotationBytes = a.rotation.EntryBytes
	return result{"threw": err != nil, "submission": submission(a.rotation.Submission), "activated": a.rotation.Activated, "paused": a.paused,
		"signerUnchanged": kid(a.key) == a.rotation.PreviousKid}, nil
}

func (s *shim) resumeRotation(req request) (result, error) {
	a, err := s.agent(req.Name)
	if err != nil {
		return nil, err
	}
	if req.Legacy {
		a.rotation.RegistryTarget = dnsid.RegistryConfig{}
	}
	rotationStore, signing := s.rotationOptions(a)
	state, err := until(s.ctx, func() (*c2sptlog.ManagedKeyRotationState, bool, error) {
		state, err := c2sptlog.ResumeManagedOperationalKeyRotation(s.ctx, c2sptlog.ResumeManagedKeyRotationOptions{Client: a.binding, Rotation: a.rotation,
			KeyProvider: a.key, RegistryClient: s.registry, Store: rotationStore, ApplicationSigning: signing, Publication: a.manager})
		return state, err == nil && state.Activated, err
	})
	if err != nil {
		return nil, err
	}
	return result{"activated": state.Activated, "paused": a.paused, "signerIsNew": kid(a.key) == state.NewKid,
		"sameBytes": bytes.Equal(state.EntryBytes, a.rotationBytes), "registryApi": string(state.RegistryTarget.API)}, nil
}

func (s *shim) history(req request) (result, error) {
	a, err := s.agent(req.Name)
	if err != nil {
		return nil, err
	}
	// A binding keeps one verified snapshot; lifecycle checks need a new one.
	events, err := until(s.ctx, func() ([]string, bool, error) {
		binding, err := s.newBinding(a.registration.PublicationConfig.LogRef)
		if err != nil {
			return nil, false, err
		}
		history, err := binding.RebuildHistory(s.ctx, a.registration.Domain)
		if err != nil {
			return nil, false, err
		}
		types := make([]string, len(history))
		for i, event := range history {
			types[i] = string(event.Type)
		}
		return types, len(types) >= req.MinEvents, nil
	})
	if err != nil {
		return nil, err
	}
	return result{"events": events}, nil
}

func (s *shim) lifecycle(req request) (result, error) {
	a, err := s.agent(req.Name)
	if err != nil {
		return nil, err
	}
	r := a.registration
	switch req.Op {
	case "registry_retire":
		_, err = s.registry.RetireAgent(s.ctx, r.Domain, &dnsid.RetireAgentRequest{AgentID: r.ID})
	case "registry_revoke":
		_, err = s.registry.RevokeAgent(s.ctx, r.Domain, &dnsid.RevokeAgentRequest{AgentID: r.ID, Reason: dnsid.RegistryRevocationReasonKeyCompromise})
	default:
		_, err = s.registry.CancelAgent(s.ctx, r.Domain, r.ID)
	}
	return result{}, err
}

func (s *shim) list(req request) (result, error) {
	rows := []map[string]string{}
	seen := map[string]bool{}
	cursor, repeated, over := "", false, false
	for {
		page, err := s.registry.ListAgents(s.ctx, &dnsid.ListAgentsOptions{Limit: req.Limit, Cursor: cursor})
		if err != nil {
			return nil, err
		}
		over = over || len(page.Agents) > req.Limit
		for _, row := range page.Agents {
			rows = append(rows, map[string]string{"id": row.ID, "domain": row.Domain, "status": row.Status})
		}
		cursor = page.NextCursor
		if cursor == "" {
			break
		}
		if seen[cursor] {
			repeated = true
			break
		}
		seen[cursor] = true
	}
	return result{"rows": rows, "overLimit": over, "repeatedCursor": repeated}, nil
}
