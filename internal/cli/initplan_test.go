package cli

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func planVar(v, status string, svc map[string]any, extra map[string]any) map[string]any {
	it := map[string]any{"variable": v, "service": svc, "status": status}
	for k, x := range extra {
		it[k] = x
	}
	return it
}

func TestInitServerPlan(t *testing.T) {
	f := newFakeDBHosted(t)
	vercel := map[string]any{"id": "vercel-minted", "name": "Vercel (short-lived)", "kind": "minted"}
	netlify := map[string]any{"id": "netlify-cli", "name": "Netlify CLI", "kind": "secret"}
	f.planItems = []any{
		planVar("VERCEL_TOKEN", "reuse", vercel, map[string]any{"reuse": []any{map[string]any{"id": "key_v", "name": "team", "linkedIn": []string{"numling/dev"}}}}),
		planVar("VERCEL_PROJECT_ID", "filled", vercel, nil),
		planVar("NETLIFY_AUTH_TOKEN", "paste", netlify, map[string]any{"paste": map[string]any{
			"fields":  []any{map[string]any{"name": "value", "label": "Netlify CLI token", "secret": true}, map[string]any{"name": "site", "label": "Site ID", "secret": false, "optional": true}},
			"getItAt": "https://app.netlify.com/user/applications",
			"howTo":   []string{"User settings → Applications → New access token."},
		}}),
	}
	path := writeDotenv(t, "shop", "OPENAI_API_KEY=sk-real-openai\nVERCEL_TOKEN=\nVERCEL_PROJECT_ID=\nNETLIFY_AUTH_TOKEN=\n")

	plan := f.run(t, "init", "--env-file", path, "--dry-run", "--json").json(t)
	if strings.Join(f.asked, ",") != "VERCEL_TOKEN,VERCEL_PROJECT_ID,NETLIFY_AUTH_TOKEN" {
		t.Fatalf("asked the plan about %v", f.asked)
	}
	reuse, missing := plan["reuse"].([]any), plan["missing"].([]any)
	if len(reuse) != 1 || reuse[0].(map[string]any)["key"] != "team" || len(missing) != 1 || missing[0].(map[string]any)["service"] != "netlify-cli" {
		t.Fatalf("reuse %v missing %v", reuse, missing)
	}
	if len(missing[0].(map[string]any)["howTo"].([]any)) != 1 {
		t.Fatalf("missing has no steps: %v", missing)
	}
	for _, s := range plan["skipped"].([]any) {
		if v := s.(map[string]any)["var"]; v == "VERCEL_TOKEN" || v == "VERCEL_PROJECT_ID" || v == "NETLIFY_AUTH_TOKEN" {
			t.Errorf("%v is still left alone", v)
		}
	}

	// Not at a terminal: the reused key is linked, the missing one listed.
	res := f.run(t, "init", "--env-file", path, "--yes", "--json")
	if len(f.connected) != 1 || f.connected[0]["key"] != "key_v" {
		t.Fatalf("connected %v: %d %s %s", f.connected, res.code, res.stdout, res.stderr)
	}

	// At a terminal: the missing key is asked for, the site left empty.
	f.connected = nil
	var out, errb bytes.Buffer
	home := t.TempDir()
	env := map[string]string{"KEYSTUB_SERVER": f.srv.URL, "KEYSTUB_API_KEY": "skcli_abc", "HOME": home}
	code := Main(Env{
		Stdin: strings.NewReader("\n"), Stdout: &out, Stderr: &errb, StdinTerminal: true,
		ReadSecret: func(string) (string, error) { return "nfp_fake_fake", nil },
		Getenv:     func(k string) string { return env[k] }, Home: filepath.Join(home, ".keystub"), Hostname: "testbox",
		Sleep: func(time.Duration) {},
	}, "init", []string{"--env-file", path, "--yes"})
	if code != 0 {
		t.Fatalf("init: %d %s %s", code, out.String(), errb.String())
	}
	var pasted map[string]any
	for _, c := range f.connected {
		if c["service"] == "netlify-cli" {
			pasted = c
		}
	}
	if pasted == nil || pasted["value"] != "nfp_fake_fake" || pasted["site"] != nil || pasted["ref"] != "init:shop.dev:netlify-cli" {
		t.Fatalf("pasted %v (all %v)", pasted, f.connected)
	}
	if !strings.Contains(errb.String(), "New access token") || strings.Contains(out.String()+errb.String(), "nfp_fake") {
		t.Fatalf("stderr %s", errb.String())
	}

	// A key the server refuses is told, and init still finishes.
	f.connected = nil
	out.Reset()
	errb.Reset()
	code = Main(Env{
		Stdin: strings.NewReader("\n"), Stdout: &out, Stderr: &errb, StdinTerminal: true,
		ReadSecret: func(string) (string, error) { return "bad", nil },
		Getenv:     func(k string) string { return env[k] }, Home: filepath.Join(home, ".keystub"), Hostname: "testbox",
		Sleep: func(time.Duration) {},
	}, "init", []string{"--env-file", path, "--yes"})
	if code != 0 || !strings.Contains(errb.String(), "that isn't a token") || !strings.Contains(out.String(), "still no key for NETLIFY_AUTH_TOKEN") {
		t.Fatalf("refused key: %d %s %s", code, out.String(), errb.String())
	}
}
