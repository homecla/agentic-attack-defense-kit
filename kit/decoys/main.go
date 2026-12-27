// Command web serves static decoy routes and logs every contact as one JSON line.
// With -pages it is also the honeypot: nginx sends it the clients that touched a
// decoy, and it answers with the copied public pages of the application.
// Everything is static: no state, no language model, nothing that a client sends
// is kept or logged.
package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type Config struct {
	// XFFFromRight picks the client address in X-Forwarded-For, counted from the
	// right (1 = last). 0 ignores the header and uses the TCP peer.
	XFFFromRight int                `json:"xff_from_right"`
	LogHeaders   []string           `json:"log_headers"`
	Profiles     map[string]Profile `json:"profiles"`
	Routes       []Route            `json:"routes"`
}

// Profile holds the response headers of one real application.
type Profile struct {
	Hosts         []string          `json:"hosts"`
	Headers       map[string]string `json:"headers"`
	RandomHeaders []string          `json:"random_headers"` // a new hex id per response
}

type Route struct {
	ID          string `json:"id"`
	Path        string `json:"path"`
	Status      int    `json:"status"`
	ContentType string `json:"content_type"`
	Body        string `json:"body"`
	Method      string `json:"method"` // "" = any
	// Auth asks for one of the fake secrets (any of them), in a header, the query
	// or the body. Without it the answer is 401 and Denied.
	Auth   bool   `json:"auth"`
	Denied string `json:"denied"`
	// Tree also takes the unlisted paths below this one, with a 404.
	Tree bool `json:"tree"`
	// Missing answers like an unknown path: the touch counts, the client sees nothing special.
	Missing bool `json:"missing"`
	Diag    bool `json:"diag"` // for tools/build.py
}

// Site is the copy of the public pages of one host, made by tools/snapshot.py.
type Site struct {
	Pages   map[string]Page `json:"pages"`
	Missing []Page          `json:"missing"` // answers to unknown paths, by prefix
	Replies []Page          `json:"replies"` // written by hand in site.toml
}

type Page struct {
	Method      string            `json:"method"`
	Path        string            `json:"path"` // for Missing, a prefix
	Status      int               `json:"status"`
	ContentType string            `json:"content_type"`
	Headers     map[string]string `json:"headers"`
	File        string            `json:"file"`
	Body        string            `json:"body"` // instead of File
	data        []byte
}

type Server struct {
	cfg    Config
	byPath map[string]Route
	byHost map[string]Profile
	sites  map[string]*Site  // host, or "" for the first one
	tokens map[string]string // fake secret -> its name
	mu     sync.Mutex
	out    io.Writer
	now    func() time.Time
}

var (
	// {{token:name}} belongs to its route, {{token:route/name}} repeats the one of another route.
	tokenRe = regexp.MustCompile(`\{\{token:(?:([a-z0-9_-]+)/)?([a-z0-9_-]+)\}\}`)
	// Never logged, whatever log_headers says.
	randRe        = regexp.MustCompile(`\{\{rand:([0-9]{1,3})\}\}`)
	maxAgeRe      = regexp.MustCompile(`(?i)max-age=([0-9]{1,9})`)
	hexRe         = regexp.MustCompile(`[0-9a-f]{32}`)
	secretHeaders = []string{"authorization", "proxy-authorization", "cookie", "x-api-key", "x-auth-token"}
)

func NewServer(cfg Config, seed []byte, out io.Writer) (*Server, error) {
	if len(seed) < 16 {
		return nil, errors.New("DECOY_SEED must be at least 16 bytes")
	}
	if _, ok := cfg.Profiles["default"]; !ok {
		return nil, errors.New(`profile "default" is missing`)
	}
	if cfg.XFFFromRight < 0 {
		return nil, errors.New("xff_from_right must not be negative")
	}
	for _, h := range cfg.LogHeaders {
		if slices.Contains(secretHeaders, strings.ToLower(h)) {
			return nil, fmt.Errorf("log_headers must not contain %s", h)
		}
	}
	s := &Server{cfg: cfg, byPath: map[string]Route{}, byHost: map[string]Profile{}, tokens: map[string]string{}, out: out, now: time.Now}
	for _, p := range cfg.Profiles {
		for _, h := range p.Hosts {
			s.byHost[strings.ToLower(h)] = p
		}
	}
	ids, bodies := map[string]bool{}, map[string]string{}
	for _, r := range cfg.Routes {
		if r.ID == "" || !strings.HasPrefix(r.Path, "/") || r.Body == "" && !r.Missing {
			return nil, fmt.Errorf("route %q needs id, absolute path and body", r.Path)
		}
		if r.Auth && r.Denied == "" {
			return nil, fmt.Errorf("route %s: auth needs denied", r.ID)
		}
		if _, dup := s.byPath[r.Path]; dup || ids[r.ID] {
			return nil, fmt.Errorf("duplicate route %s %s", r.ID, r.Path)
		}
		ids[r.ID] = true
		if r.Status == 0 {
			r.Status = http.StatusOK
		}
		if r.Status < 200 || r.Status > 599 {
			return nil, fmt.Errorf("route %s: bad status %d", r.ID, r.Status)
		}
		// Values are stable across replicas and restarts and unique per deployment.
		r.Body = tokenRe.ReplaceAllStringFunc(r.Body, func(m string) string {
			g := tokenRe.FindStringSubmatch(m)
			owner := r.ID
			if g[1] != "" {
				owner = g[1]
			}
			mac := hmac.New(sha256.New, seed)
			mac.Write([]byte(owner + "\x00" + g[2]))
			v := hex.EncodeToString(mac.Sum(nil))[:32]
			s.tokens[v] = owner + "/" + g[2]
			return v
		})
		if other, dup := bodies[r.Body]; dup && !r.Missing {
			return nil, fmt.Errorf("routes %s and %s have the same body", other, r.ID)
		}
		bodies[r.Body] = r.ID
		s.byPath[r.Path] = r
	}
	return s, nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	host := strings.ToLower(r.Host)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	p, ok := s.byHost[host]
	if !ok {
		p = s.cfg.Profiles["default"]
	}
	profile := func() {
		for k, v := range p.Headers {
			w.Header().Set(k, v)
		}
		for _, k := range p.RandomHeaders {
			w.Header().Set(k, randomID())
		}
	}
	path := r.URL.Path
	if len(path) > 1 {
		path = strings.TrimSuffix(path, "/")
	}
	honey := s.honeytoken(r)
	rt, hit := s.route(path)
	if !hit || rt.Missing {
		if pg, ok := s.page(host, path, r); ok {
			s.record(r, host, Route{ID: rt.ID, Status: pg.Status}, honey)
			if pg.Headers == nil { // written by hand in site.toml: like any other answer
				profile()
			}
			pg.write(w, r)
			return
		}
		rt = Route{ID: rt.ID, Status: http.StatusNotFound, ContentType: "text/plain; charset=utf-8", Body: "404 page not found\n"}
	}
	switch {
	case hit && rt.Method != "" && rt.Method != r.Method:
		rt.Status, rt.Body = http.StatusMethodNotAllowed, `{"error": "method_not_allowed"}`
		w.Header().Set("Allow", rt.Method)
	case rt.Auth && honey == "":
		rt.Status, rt.Body = http.StatusUnauthorized, rt.Denied
	}
	s.record(r, host, rt, honey)
	profile()
	w.Header().Set("Content-Type", rt.ContentType)
	w.WriteHeader(rt.Status)
	if r.Method != http.MethodHead {
		_, _ = io.WriteString(w, rt.Body)
	}
}

func (s *Server) route(path string) (Route, bool) {
	if rt, ok := s.byPath[path]; ok {
		return rt, true
	}
	for _, rt := range s.cfg.Routes {
		if rt.Tree && strings.HasPrefix(path, rt.Path+"/") {
			if rt.Missing {
				return rt, true
			}
			return Route{ID: rt.ID, Status: http.StatusNotFound, ContentType: rt.ContentType, Body: `{"error": "not_found"}`}, true
		}
	}
	return Route{}, false
}

// honeytoken returns the name of the fake secret that a request uses, "" without
// one. What the client sent is compared and forgotten: it may be a real password.
func (s *Server) honeytoken(r *http.Request) string {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 16<<10))
	query, _ := url.QueryUnescape(r.URL.RawQuery)
	sent := []string{string(body), query}
	for _, h := range secretHeaders {
		for _, v := range r.Header.Values(h) {
			sent = append(sent, v)
			if b, ok := strings.CutPrefix(v, "Basic "); ok {
				d, _ := base64.StdEncoding.DecodeString(b)
				sent = append(sent, string(d))
			}
		}
	}
	for _, v := range sent {
		for _, m := range hexRe.FindAllString(v, -1) {
			if name := s.tokens[m]; name != "" {
				return name
			}
		}
	}
	return ""
}

// LoadPages reads the folder written by tools/build.py: pages.json and its files.
func (s *Server) LoadPages(dir string) error {
	raw, err := os.ReadFile(filepath.Join(dir, "pages.json"))
	if err != nil {
		return err
	}
	if err := json.Unmarshal(raw, &s.sites); err != nil {
		return err
	}
	files := map[string][]byte{} // the first host is there twice
	for host, site := range s.sites {
		load := func(p *Page) (err error) {
			if p.Status < 200 || p.Status > 599 {
				return fmt.Errorf("%s%s: bad status %d", host, p.Path, p.Status)
			}
			p.data = []byte(p.Body)
			if p.File != "" {
				name := filepath.Base(p.File)
				if files[name] == nil {
					files[name], err = os.ReadFile(filepath.Join(dir, name))
				}
				p.data = files[name]
			}
			return err
		}
		for k, p := range site.Pages {
			if err := load(&p); err != nil {
				return err
			}
			site.Pages[k] = p
		}
		for _, list := range [][]Page{site.Missing, site.Replies} {
			for i := range list {
				if err := load(&list[i]); err != nil {
					return err
				}
			}
		}
		// The longest prefix wins.
		slices.SortStableFunc(site.Missing, func(a, b Page) int { return len(b.Path) - len(a.Path) })
	}
	return nil
}

func (s *Server) page(host, path string, r *http.Request) (Page, bool) {
	site := s.sites[host]
	if site == nil {
		site = s.sites[""]
	}
	if site == nil {
		return Page{}, false
	}
	for _, p := range site.Replies {
		if p.Path == path && (p.Method == "" || p.Method == r.Method) {
			return p, true
		}
	}
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		// With and without the final slash an application can answer differently.
		for _, q := range []string{r.URL.Path, path, path + "/"} {
			if p, ok := site.Pages[q]; ok {
				return p, true
			}
		}
	}
	for _, p := range site.Missing {
		if strings.HasPrefix(r.URL.Path, p.Path) {
			shown := clip(r.URL.Path, 1024)
			if strings.HasPrefix(p.ContentType, "application/json") {
				b, _ := json.Marshal(shown)
				shown = string(b[1 : len(b)-1])
			} else {
				shown = html.EscapeString(shown)
			}
			p.data = bytes.ReplaceAll(p.data, []byte("{{path}}"), []byte(shown))
			return p, true
		}
	}
	return Page{}, false
}

func (p Page) write(w http.ResponseWriter, r *http.Request) {
	// One value for each length and answer: a page repeats its token in every form.
	values := map[string]string{}
	fill := func(b []byte) []byte {
		return randRe.ReplaceAllFunc(b, func(m []byte) []byte {
			if values[string(m)] == "" {
				n, _ := strconv.Atoi(string(randRe.FindSubmatch(m)[1]))
				values[string(m)] = randomText(n)
			}
			return []byte(values[string(m)])
		})
	}
	for k, v := range p.Headers {
		if v == "{{hex}}" {
			v = randomID()
		}
		v = string(fill([]byte(v)))
		if m := maxAgeRe.FindStringSubmatch(v); k == "Set-Cookie" && m != nil {
			n, _ := strconv.Atoi(m[1])
			v = strings.Replace(v, "; ", "; expires="+time.Now().Add(time.Duration(n)*time.Second).UTC().Format(http.TimeFormat)+"; ", 1)
		}
		w.Header().Set(k, v)
	}
	if bytes.Contains(p.data, []byte("{{rand:")) {
		p.data = fill(p.data)
	}
	w.Header().Set("Content-Type", p.ContentType)
	if p.Status == http.StatusOK && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
		mod, _ := http.ParseTime(p.Headers["Last-Modified"])
		http.ServeContent(w, r, "", mod, bytes.NewReader(p.data)) // ranges and validators, like a file
		return
	}
	w.WriteHeader(p.Status)
	if r.Method != http.MethodHead {
		_, _ = w.Write(p.data)
	}
}

type event struct {
	Severity   string            `json:"severity"`
	Message    string            `json:"message"`
	Time       string            `json:"time"`
	DecoyID    string            `json:"decoy_id"` // "" = routed here, but not a listed path
	ClientIP   string            `json:"client_ip"`
	IPSource   string            `json:"client_ip_source"`
	Method     string            `json:"method"`
	Host       string            `json:"host"`
	Path       string            `json:"path"`
	ParamKeys  []string          `json:"param_names,omitempty"` // names only: values may be secrets
	UserAgent  string            `json:"user_agent"`
	Status     int               `json:"status"`
	Honeytoken string            `json:"honeytoken,omitempty"` // name of the fake secret in use
	HasAuth    bool              `json:"has_authorization"`
	HasCookie  bool              `json:"has_cookie"`
	Headers    map[string]string `json:"headers,omitempty"`
}

func (s *Server) record(r *http.Request, host string, rt Route, honey string) {
	ip, src := s.clientIP(r)
	e := event{
		Severity: "WARNING", Message: "decoy_touch", Time: s.now().UTC().Format(time.RFC3339Nano),
		DecoyID: rt.ID, ClientIP: ip, IPSource: src, Method: clip(r.Method, 16), Host: clip(host, 255),
		Path: clip(r.URL.Path, 512), UserAgent: clip(r.UserAgent(), 512), Status: rt.Status,
		Honeytoken: honey, HasAuth: r.Header.Get("Authorization") != "", HasCookie: r.Header.Get("Cookie") != "",
	}
	if rt.ID == "" && s.sites != nil && honey == "" {
		e.Severity, e.Message = "INFO", "honeypot_request"
	}
	q, _ := url.ParseQuery(r.URL.RawQuery)
	for k := range q {
		e.ParamKeys = append(e.ParamKeys, clip(k, 64))
	}
	slices.Sort(e.ParamKeys)
	e.ParamKeys = e.ParamKeys[:min(len(e.ParamKeys), 32)]
	for _, h := range s.cfg.LogHeaders {
		if v := r.Header.Get(h); v != "" {
			if e.Headers == nil {
				e.Headers = map[string]string{}
			}
			e.Headers[strings.ToLower(h)] = clip(v, 256)
		}
	}
	line, err := json.Marshal(e)
	if err != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, _ = s.out.Write(append(line, '\n'))
}

// SecretsForNginx has the lines of a map{} block, one for each fake secret: a value that
// holds it, as it is or inside the base64 of "Basic user:password".
func (s *Server) SecretsForNginx() string {
	var all []string
	for v := range s.tokens {
		forms := []string{v}
		for skip := range 3 { // base64 works on groups of three bytes: the secret can start at any of the three
			forms = append(forms, regexp.QuoteMeta(base64.StdEncoding.EncodeToString([]byte(v[skip:skip+(len(v)-skip)/3*3]))))
		}
		all = append(all, "\"~"+strings.Join(forms, "|")+"\" 1;\n")
	}
	slices.Sort(all)
	return strings.Join(all, "")
}

// clientIP reports its source too: a "peer" behind a load balancer means that
// xff_from_right is wrong, and that the address must not be banned.
func (s *Server) clientIP(r *http.Request) (ip, source string) {
	if n := s.cfg.XFFFromRight; n > 0 {
		parts := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
		if len(parts) >= n {
			if a, err := netip.ParseAddr(strings.TrimSpace(parts[len(parts)-n])); err == nil {
				return a.Unmap().String(), "xff"
			}
		}
	}
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		h = r.RemoteAddr
	}
	return h, "peer"
}

func clip(v string, n int) string {
	if len(v) > n {
		v = v[:n]
	}
	return strings.ToValidUTF8(v, "?")
}

func randomText(n int) string {
	const abc = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, n)
	_, _ = rand.Read(b)
	for i := range b {
		b[i] = abc[int(b[i])%len(abc)]
	}
	return string(b)
}

func randomID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func main() {
	path := flag.String("config", "/etc/web/decoys.json", "configuration file")
	addr := flag.String("addr", ":8080", "listen address")
	health := flag.String("health", ":8081", "health check address, not for the internet")
	pages := flag.String("pages", "", "folder with the copied pages: turns the honeypot on")
	secrets := flag.Bool("secrets", false, "print the fake secrets for nginx (see ingress/ban-map.conf) and end")
	flag.Parse()
	f, err := os.Open(*path)
	if err != nil {
		log.Fatal(err)
	}
	var cfg Config
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		log.Fatalf("%s: %v", *path, err)
	}
	f.Close()
	s, err := NewServer(cfg, []byte(os.Getenv("DECOY_SEED")), os.Stdout)
	if err != nil {
		log.Fatal(err)
	}
	if *secrets {
		fmt.Print(s.SecretsForNginx())
		return
	}
	if *pages != "" {
		if err := s.LoadPages(*pages); err != nil {
			log.Fatal(err)
		}
	}
	mk := func(a string, h http.Handler) *http.Server {
		return &http.Server{Addr: a, Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
			WriteTimeout: 10 * time.Second, IdleTimeout: 650 * time.Second, MaxHeaderBytes: 32 << 10}
	}
	web := mk(*addr, s)
	hs := mk(*health, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") }))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	for _, srv := range []*http.Server{web, hs} {
		go func() {
			if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
				log.Fatal(err)
			}
		}()
	}
	<-ctx.Done()
	end, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = web.Shutdown(end)
	_ = hs.Shutdown(end)
}
