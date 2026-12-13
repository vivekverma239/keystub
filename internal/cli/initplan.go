package cli

import (
	"fmt"
	"io"
	"slices"
	"strings"
)

// The hosted server's connect plan, in init: what it says about the
// variables init couldn't set up from the file. A saved key the account
// has for the service is linked (reuse), and a key no file holds is asked
// for at the terminal (missing). A self-hosted server has no plan: init
// works as before.

// connectItem is one service the server's plan adds to init's own steps.
type connectItem struct {
	Var      string       `json:"var"`
	Service  string       `json:"service"`
	Name     string       `json:"name"`
	Kind     string       `json:"kind"`
	Key      string       `json:"key,omitempty"`   // reuse: the saved key's name
	KeyID    string       `json:"keyId,omitempty"` // reuse: its ID
	LinkedIn []string     `json:"linkedIn,omitempty"`
	Fields   []pasteField `json:"fields,omitempty"` // missing: what to paste
	GetItAt  string       `json:"getItAt,omitempty"`
	HowTo    []string     `json:"howTo,omitempty"` // missing: how to make a narrow key
	// Done is set once init linked it (reuse, or a key pasted at the
	// terminal); a missing key left empty stays false.
	Done bool `json:"done"`
}

type pasteField struct {
	Name     string `json:"name"`
	Label    string `json:"label"`
	Secret   bool   `json:"secret"`
	Optional bool   `json:"optional,omitempty"`
}

type planItem struct {
	Variable *string `json:"variable"`
	Service  *struct {
		ID   string `json:"id"`
		Name string `json:"name"`
		Kind string `json:"kind"`
	} `json:"service"`
	Status string `json:"status"`
	Reuse  []struct {
		ID       string   `json:"id"`
		Name     string   `json:"name"`
		LinkedIn []string `json:"linkedIn"`
	} `json:"reuse"`
	Paste *struct {
		Fields  []pasteField `json:"fields"`
		GetItAt string       `json:"getItAt"`
		HowTo   []string     `json:"howTo"`
	} `json:"paste"`
}

// serverPlan asks the server's plan about names, the variables init has
// no step for, and fills plan.Reuse and plan.Missing. A variable the plan
// covers (reuse, paste, or filled by a linked service) is no longer
// listed as left alone.
func (c *ctx) serverPlan(plan *initPlan, names []string) error {
	covered := map[string]bool{}
	stepVar := map[string]bool{}
	for _, st := range plan.Steps {
		covered[st.Service] = true
		stepVar[st.Var] = true
	}
	var ask []string
	for _, n := range names {
		if !stepVar[n] {
			ask = append(ask, n)
		}
	}
	if len(ask) == 0 {
		return nil
	}
	var out struct {
		Items []planItem `json:"items"`
	}
	if err := c.call("POST", "/api/connect/plan", map[string]any{"env": plan.Env, "variables": ask}, &out); err != nil {
		if e, ok := err.(*Error); ok && e.Code == ExitNotFound {
			return nil // a server with no plan (self-hosted)
		}
		return fmt.Errorf("asking the server's plan: %w", err)
	}
	handled := map[string]bool{}
	for _, it := range out.Items {
		if it.Variable == nil || it.Service == nil {
			continue
		}
		v, s := *it.Variable, it.Service
		item := connectItem{Var: v, Service: s.ID, Name: s.Name, Kind: s.Kind}
		switch {
		case it.Status == "filled" || it.Status == "linked":
			handled[v] = true
			continue
		case covered[s.ID]:
			handled[v] = true // another variable of the same service has a step
			continue
		case it.Status == "reuse" && len(it.Reuse) > 0:
			item.Key, item.KeyID, item.LinkedIn = it.Reuse[0].Name, it.Reuse[0].ID, it.Reuse[0].LinkedIn
			plan.Reuse = append(plan.Reuse, item)
		case it.Status == "paste" && it.Paste != nil:
			item.Fields, item.GetItAt, item.HowTo = it.Paste.Fields, it.Paste.GetItAt, it.Paste.HowTo
			plan.Missing = append(plan.Missing, item)
		default:
			continue
		}
		covered[s.ID] = true
		handled[v] = true
	}
	plan.Skipped = slices.DeleteFunc(plan.Skipped, func(s skipped) bool { return handled[s.Var] })
	return nil
}

// canAsk says whether init may ask for missing keys: a person at the
// terminal, not a JSON caller.
func (c *ctx) canAsk() bool {
	return c.StdinTerminal && c.ReadSecret != nil && !c.json
}

// askMissing asks at the terminal for each missing key's fields, and
// returns the connect items for those given. A key left empty is skipped.
func (c *ctx) askMissing(plan *initPlan) []map[string]any {
	var items []map[string]any
	for i := range plan.Missing {
		m := &plan.Missing[i]
		where := ""
		if m.GetItAt != "" {
			where = " (get it at " + m.GetItAt + ")"
		}
		fmt.Fprintf(c.Stderr, "%s needs a %s key%s; press Enter to skip.\n", m.Var, m.Name, where)
		for _, h := range m.HowTo {
			fmt.Fprintf(c.Stderr, "    %s\n", h)
		}
		body := map[string]any{"service": m.Service, "name": plan.KeyName, "ref": "init:" + strings.ReplaceAll(plan.Env, "/", ".") + ":" + m.Service}
		if m.Kind == "secret" || m.Kind == "database" {
			body["name"] = strings.ReplaceAll(plan.Env, "/", "-")
		}
		if m.Kind == "database" {
			body["variable"] = m.Var
		}
		ok := true
		for _, f := range m.Fields {
			var v string
			var err error
			if f.Secret {
				v, err = c.ReadSecret("  " + f.Label + ": ")
			} else {
				opt := ""
				if f.Optional {
					opt = " (optional)"
				}
				fmt.Fprintf(c.Stderr, "  %s%s: ", f.Label, opt)
				v, err = readLine(c.Stdin)
				if err == io.EOF && v != "" {
					err = nil
				}
			}
			v = strings.TrimSpace(v)
			if err != nil || v == "" {
				if f.Optional && err == nil {
					continue
				}
				ok = false
				break
			}
			body[f.Name] = v
		}
		if !ok {
			fmt.Fprintf(c.Stderr, "  skipped %s\n", m.Var)
			continue
		}
		items = append(items, body)
	}
	return items
}

// connectRest links the reused keys and saves the pasted ones in one call
// to the server, marking each done. An item the server refuses is told,
// not fatal: init's own steps are already done.
func (c *ctx) connectRest(plan *initPlan, pasted []map[string]any) error {
	var items []map[string]any
	for _, r := range plan.Reuse {
		items = append(items, map[string]any{"service": r.Service, "key": r.KeyID})
	}
	items = append(items, pasted...)
	if len(items) == 0 {
		return nil
	}
	var out struct {
		Items []struct {
			Service string `json:"service"`
			Result  string `json:"result"`
			Error   *struct {
				Message string `json:"message"`
			} `json:"error"`
		} `json:"items"`
	}
	if err := c.call("POST", "/api/connect", map[string]any{"env": plan.Env, "create": true, "items": items}, &out); err != nil {
		return fmt.Errorf("connecting the rest: %w", err)
	}
	for _, r := range out.Items {
		if r.Result == "error" {
			msg := "not connected"
			if r.Error != nil {
				msg = r.Error.Message
			}
			fmt.Fprintf(c.Stderr, "%s: %s\n", r.Service, msg)
			continue
		}
		for i := range plan.Reuse {
			if plan.Reuse[i].Service == r.Service {
				plan.Reuse[i].Done = true
			}
		}
		for i := range plan.Missing {
			if plan.Missing[i].Service == r.Service {
				plan.Missing[i].Done = true
			}
		}
	}
	return nil
}

// printConnect prints the plan's reuse and missing lines.
func (c *ctx) printConnect(w io.Writer, plan initPlan) {
	for _, r := range plan.Reuse {
		in := ""
		if len(r.LinkedIn) > 0 {
			in = ", as in " + strings.Join(r.LinkedIn, ", ")
		}
		fmt.Fprintf(w, "  - %s: use the saved key %q%s, link it (for %s)\n", r.Service, r.Key, in, r.Var)
	}
	if len(plan.Missing) == 0 {
		return
	}
	then := "add it with keystub keys add SERVICE, or on the environment's Variables page in the dashboard"
	if c.canAsk() && !plan.DryRun {
		then = "init asks for it after you confirm"
	}
	for _, m := range plan.Missing {
		where := ""
		if m.GetItAt != "" {
			where = ", from " + m.GetItAt
		}
		fmt.Fprintf(w, "  - %s: no key yet for %s%s (%s)\n", m.Service, m.Var, where, then)
		if plan.DryRun {
			for _, h := range m.HowTo {
				fmt.Fprintf(w, "      %s\n", h)
			}
		}
	}
}
