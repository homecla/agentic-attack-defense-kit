package main

import (
	"bytes"
	"cmp"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

const testSeed = "test-seed-0123456789"

func load(t *testing.T) Config {
	t.Helper()
	b, err := os.ReadFile(cmp.Or(os.Getenv("DECOYS"), "candidates.json"))
	if err != nil {
		t.Fatal(err)
	}
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	c.XFFFromRight = 2 // the cases of TestClientIP, whatever the site has
	return c
}

func serve(t *testing.T, seed string, req *http.Request) (*httptest.ResponseRecorder, string) {
	t.Helper()
	var out bytes.Buffer
	s, err := NewServer(load(t), []byte(seed), &out)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, req)
	return w, out.String()
}

// ask is the request that a route answers with 200: with the fake secret of /example-decoy/settings.txt when it wants one.
func ask(t *testing.T, r Route, seed, slash string) *http.Request {
	req := httptest.NewRequest(cmp.Or(r.Method, "GET"), r.Path+slash, nil)
	if r.Auth {
		req.Header.Set("Authorization", "Bearer "+secretOf(t, seed))
	}
	return req
}

func secretOf(t *testing.T, seed string) string {
	var out bytes.Buffer
	s, err := NewServer(load(t), []byte(seed), &out)
	if err != nil {
		t.Fatal(err)
	}
	for v, name := range s.tokens {
		if name == "settings/db" {
			return v
		}
	}
	t.Skip("no /example-decoy/settings.txt decoy here")
	return ""
}

func TestRoutes(t *testing.T) {
	c := load(t)
	seen := map[string]string{}
	for _, r := range c.Routes {
		a, line := serve(t, testSeed, ask(t, r, testSeed, ""))
		b, _ := serve(t, testSeed, ask(t, r, testSeed, "/"))
		if r.Missing {
			if a.Code != 404 || !strings.Contains(line, `"decoy_id":"`+r.ID+`"`) {
				t.Errorf("%s: %d %s", r.Path, a.Code, line)
			}
			continue
		}
		if a.Code != 200 || a.Body.String() != b.Body.String() {
			t.Errorf("%s: status %d or unstable body", r.Path, a.Code)
		}
		if other := seen[a.Body.String()]; other != "" {
			t.Errorf("%s and %s share a body", r.Path, other)
		}
		seen[a.Body.String()] = r.Path
		if strings.Contains(a.Body.String(), "{{") {
			t.Errorf("%s: unexpanded token", r.Path)
		}
		for k, v := range c.Profiles["default"].Headers {
			if a.Header().Get(k) != v {
				t.Errorf("%s: header %s = %q", r.Path, k, a.Header().Get(k))
			}
		}
		for _, k := range c.Profiles["default"].RandomHeaders {
			if a.Header().Get(k) == "" || a.Header().Get(k) == b.Header().Get(k) {
				t.Errorf("%s: %s missing or repeated", r.Path, k)
			}
		}
		if !strings.Contains(line, `"decoy_id":"`+r.ID+`"`) {
			t.Errorf("%s: log %s", r.Path, line)
		}
	}
	a, _ := serve(t, testSeed, httptest.NewRequest("GET", "/example-decoy/settings.txt", nil))
	b, _ := serve(t, "another-seed-0123456789", httptest.NewRequest("GET", "/example-decoy/settings.txt", nil))
	if a.Body.String() == b.Body.String() {
		t.Error("two deployments share the same fake values")
	}
}

func TestLogHasNoSecrets(t *testing.T) {
	req := httptest.NewRequest("POST", "/example-decoy/users.json?token=QUERYSECRET", strings.NewReader("BODYSECRET"))
	req.Header.Set("Authorization", "Bearer AUTHSECRET")
	req.Header.Set("Cookie", "s=COOKIESECRET")
	_, line := serve(t, testSeed, req)
	for _, s := range []string{"QUERYSECRET", "BODYSECRET", "AUTHSECRET", "COOKIESECRET"} {
		if strings.Contains(line, s) {
			t.Errorf("log contains %s: %s", s, line)
		}
	}
	if !strings.Contains(line, `"param_names":["token"]`) || !strings.Contains(line, `"has_authorization":true`) {
		t.Errorf("log = %s", line)
	}
	c := load(t)
	c.LogHeaders = []string{"Cookie"}
	if _, err := NewServer(c, []byte(testSeed), &bytes.Buffer{}); err == nil {
		t.Error("log_headers accepted Cookie")
	}
}

func TestClientIP(t *testing.T) {
	for _, tc := range []struct{ xff, want string }{
		{"203.0.113.9, 198.51.100.1", `"client_ip":"203.0.113.9","client_ip_source":"xff"`},
		{"1.1.1.1, 203.0.113.9, 198.51.100.1", `"client_ip":"203.0.113.9"`}, // a forged entry is ignored
		{"", `"client_ip":"192.0.2.1","client_ip_source":"peer"`},
		{"junk, 198.51.100.1", `"client_ip_source":"peer"`},
	} {
		req := httptest.NewRequest("GET", "/example-decoy/settings.txt", nil)
		if tc.xff != "" {
			req.Header.Set("X-Forwarded-For", tc.xff)
		}
		if _, line := serve(t, testSeed, req); !strings.Contains(line, tc.want) {
			t.Errorf("xff %q: %s", tc.xff, line)
		}
	}
}

func TestUnknownPathAndSeed(t *testing.T) {
	w, line := serve(t, testSeed, httptest.NewRequest("GET", "/nope", nil))
	if w.Code != 404 || !strings.Contains(line, `"decoy_id":""`) {
		t.Errorf("%d %s", w.Code, line)
	}
	if _, err := NewServer(load(t), []byte("short"), &bytes.Buffer{}); err == nil {
		t.Error("short seed accepted")
	}
}

func TestHoneypot(t *testing.T) {
	c := load(t)
	i := slices.IndexFunc(c.Routes, func(r Route) bool { return r.Auth && r.Method == "" })
	if i < 0 {
		t.Skip("no tree here")
	}
	path := c.Routes[i].Path
	if w, _ := serve(t, testSeed, httptest.NewRequest("GET", path, nil)); w.Code != 401 || w.Body.String() != c.Routes[i].Denied {
		t.Errorf("no secret: %d %s", w.Code, w.Body)
	}
	// A real password typed here must leave no trace.
	w, line := serve(t, testSeed, httptest.NewRequest("POST", "/example-console/session", strings.NewReader(`{"login":"USERNAME","secret":"REALPASSWORD"}`)))
	if w.Code != 401 || strings.Contains(line, "REALPASSWORD") || strings.Contains(line, "USERNAME") || strings.Contains(line, "honeytoken") {
		t.Errorf("wrong secret: %d %s", w.Code, line)
	}
	secret := secretOf(t, testSeed)
	w, line = serve(t, testSeed, httptest.NewRequest("POST", "/example-console/session", strings.NewReader(`{"login":"a","secret":"`+secret+`"}`)))
	if w.Code != 200 || !strings.Contains(line, `"honeytoken":"settings/db"`) || strings.Contains(line, secret) {
		t.Errorf("fake secret: %d %s", w.Code, line)
	}
	if w, line = serve(t, testSeed, httptest.NewRequest("GET", "/example-console/nope", nil)); w.Code != 404 || !strings.Contains(line, `"decoy_id":"console"`) {
		t.Errorf("tree: %d %s", w.Code, line)
	}

	dir := t.TempDir()
	os.WriteFile(dir+"/pages.json", []byte(`{"": {"pages": {"/": {"status": 200, "content_type": "text/html", "headers": {"Etag": "\"x\""}, "file": "f"}},
		"missing": [{"path": "/", "status": 404, "content_type": "text/html", "body": "no {{path}}"}, {"path": "/api/", "status": 500, "content_type": "application/json", "body": "{\"p\":\"{{path}}\"}"}],
		"replies": [{"method": "POST", "path": "/login", "status": 401, "content_type": "text/plain", "body": "bad"}]}}`), 0o600)
	os.WriteFile(dir+"/f", []byte("home"), 0o600)
	var out bytes.Buffer
	s, err := NewServer(c, []byte(testSeed), &out)
	if err == nil {
		err = s.LoadPages(dir)
	}
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		method, path, body string
		code               int
	}{{"GET", "/", "home", 200}, {"GET", "/<b>", "no /&lt;b&gt;", 404}, {"GET", "/api/%22x", `{"p":"/api/\"x"}`, 500}, {"POST", "/login", "bad", 401}, {"GET", "/login", "no /login", 404}} {
		w := httptest.NewRecorder()
		s.ServeHTTP(w, httptest.NewRequest(tc.method, tc.path, nil))
		if w.Code != tc.code || w.Body.String() != tc.body {
			t.Errorf("%s %s: %d %s", tc.method, tc.path, w.Code, w.Body)
		}
	}
	if !strings.Contains(out.String(), "honeypot_request") || strings.Contains(out.String(), "decoy_touch") {
		t.Error(out.String())
	}
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("If-None-Match", `"x"`)
	w = httptest.NewRecorder()
	if s.ServeHTTP(w, req); w.Code != 304 {
		t.Errorf("validator: %d", w.Code)
	}
}

func TestSecretsForNginx(t *testing.T) {
	var out bytes.Buffer
	s, err := NewServer(load(t), []byte(testSeed), &out)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(s.SecretsForNginx()), "\n")
	if len(lines) != len(s.tokens) {
		t.Fatalf("%d lines for %d secrets", len(lines), len(s.tokens))
	}
	match := func(v string) (n int) {
		for _, l := range lines {
			if len(l) > 4000 { // nginx refuses longer parameters
				t.Fatal("too long for nginx")
			}
			if regexp.MustCompile(strings.TrimSuffix(strings.TrimPrefix(l, "\"~"), "\" 1;")).MatchString(v) {
				n++
			}
		}
		return n
	}
	secret := secretOf(t, testSeed)
	for _, user := range []string{"", "a", "ab", "abc", "app_rw"} {
		if v := "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+secret)); match(v) != 1 {
			t.Errorf("user %q: no match", user)
		}
	}
	if match("Bearer "+secret) != 1 || match("Bearer 0123456789abcdef0123456789abcdef Basic YWxhZGRpbjpvcGVuc2VzYW1l") != 0 {
		t.Error("bearer, or a foreign value")
	}
	// On a path that is not a decoy, a fake secret is a touch: ban.py diverts on it.
	r := httptest.NewRequest("GET", "/account", nil)
	r.Header.Set("Authorization", "Bearer "+secret)
	s.sites = map[string]*Site{}
	s.ServeHTTP(httptest.NewRecorder(), r)
	if l := out.String(); !strings.Contains(l, `"decoy_touch"`) || !strings.Contains(l, `"honeytoken":"settings/db"`) || strings.Contains(l, secret) {
		t.Error(l)
	}
}
