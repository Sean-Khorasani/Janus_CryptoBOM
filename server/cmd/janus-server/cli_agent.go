package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/google/uuid"
	"github.com/janus-cbom/janus/server/internal/agentauth"
	"github.com/janus-cbom/janus/server/internal/config"
	"github.com/janus-cbom/janus/server/internal/store"
)

// runAgentCLI dispatches `janus-server agent <enroll|revoke|disable|activate|list>` to manage
// per-agent identities (WP-029 P1). Uses JANUS_DATABASE_URL; enroll (derived mode) needs the
// master key in JANUS_AGENT_KEY_MASTER (hex) or JANUS_AGENT_KEY_MASTER_FILE — the master stays
// server-side, each agent receives only its own derived key.
func runAgentCLI(args []string) {
	if len(args) == 0 {
		agentUsage()
		os.Exit(2)
	}
	switch args[0] {
	case "enroll":
		agentEnroll(args[1:])
	case "token":
		agentTokenCLI(args[1:])
	case "bulk-enroll":
		agentBulkEnroll(args[1:])
	case "rotate":
		agentRotate(args[1:])
	case "revoke":
		agentSetStatus(args[1:], "revoked")
	case "disable":
		agentSetStatus(args[1:], "disabled")
	case "activate":
		agentSetStatus(args[1:], "active")
	case "list":
		agentList()
	default:
		agentUsage()
		os.Exit(2)
	}
}

func agentUsage() {
	fmt.Fprintln(os.Stderr, `usage: janus-server agent <sub> [flags]
  enroll   --label <name> --host-uuid <uuid> [--tenant <id>]   create an identity bound to a host; prints agent_id + derived key
  token create --tenant <id> [--label <name>] [--host-uuid <uuid>] [--ttl 30m] [--created-by <who>]
                                                mint a one-time TTL-bounded enrollment token (hash stored only)
  token list                                    list enrollment tokens with active/used/expired/revoked state
  token revoke --id <token_id>                  revoke an unused enrollment token
  bulk-enroll --csv <file>                      CSV (host_uuid,label,tenant) bulk per-agent enrollment (no tokens)
  rotate   --id <agent_id> [--revoke-old]       mint a replacement identity for the same host; old stays active until revoked unless --revoke-old
  revoke   --id <agent_id> [--reason <text>]     revoke an agent (instant, isolated)
  disable  --id <agent_id>                        pause an agent (reversible)
  activate --id <agent_id>                        re-enable a disabled agent
  list                                            list agent identities
Env: JANUS_DATABASE_URL or JANUS_DATABASE_URL_FILE; enroll/token/bulk/rotate need JANUS_AGENT_KEY_MASTER (hex) or JANUS_AGENT_KEY_MASTER_FILE.`)
}

func agentStore() (*store.Postgres, context.Context) {
	dbURL := os.Getenv("JANUS_DATABASE_URL")
	if dbURL == "" {
		if path := os.Getenv("JANUS_DATABASE_URL_FILE"); path != "" {
			raw, err := os.ReadFile(path)
			if err != nil {
				fmt.Fprintln(os.Stderr, "agent: read JANUS_DATABASE_URL_FILE:", err)
				os.Exit(1)
			}
			dbURL = strings.TrimSpace(string(raw))
		}
	}
	if dbURL == "" {
		dbURL = config.DefaultDatabaseURL
	}
	ctx := context.Background()
	pg, err := store.NewPostgres(ctx, store.PostgresConfig{
		DatabaseURL: dbURL,
		MaxConns:    config.DefaultDBMaxConns,
		MinConns:    config.DefaultDBMinConns,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "agent: connect postgres:", err)
		os.Exit(1)
	}
	if err := pg.EnsureSchema(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "agent: ensure schema:", err)
		os.Exit(1)
	}
	return pg, ctx
}

func agentMasterKey() []byte {
	if path := os.Getenv("JANUS_AGENT_KEY_MASTER_FILE"); path != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			fmt.Fprintln(os.Stderr, "agent enroll: read JANUS_AGENT_KEY_MASTER_FILE:", err)
			os.Exit(1)
		}
		return []byte(strings.TrimSpace(string(raw)))
	}
	m := strings.TrimSpace(os.Getenv("JANUS_AGENT_KEY_MASTER"))
	if m == "" {
		fmt.Fprintln(os.Stderr, "agent enroll: set JANUS_AGENT_KEY_MASTER (hex) or JANUS_AGENT_KEY_MASTER_FILE")
		os.Exit(1)
	}
	return []byte(m)
}

func agentEnroll(args []string) {
	fs := flag.NewFlagSet("agent enroll", flag.ExitOnError)
	label := fs.String("label", "", "human label for the agent")
	hostUUID := fs.String("host-uuid", "", "asset host_uuid to bind (required)")
	tenant := fs.String("tenant", "default", "tenant the agent's assets belong to (WP-020)")
	_ = fs.Parse(args)
	if strings.TrimSpace(*hostUUID) == "" {
		fmt.Fprintln(os.Stderr, "agent enroll: --host-uuid is required so the credential is bound to one host")
		os.Exit(2)
	}

	master := agentMasterKey()
	agentID := uuid.NewString()
	key, err := agentauth.DeriveKey(master, agentID)
	if err != nil {
		fmt.Fprintln(os.Stderr, "agent enroll: derive key:", err)
		os.Exit(1)
	}
	pg, ctx := agentStore()
	defer pg.Close()
	if err := pg.UpsertAgentCredential(ctx, &store.AgentCredential{
		AgentID: agentID, HostUUID: *hostUUID, KeyMode: "derived", Status: "active", Label: *label, TenantID: *tenant, EnrolledBy: "cli",
	}); err != nil {
		fmt.Fprintln(os.Stderr, "agent enroll:", err)
		os.Exit(1)
	}
	fmt.Println("# Per-agent identity enrolled — put these in the agent package (janus-agent.toml):")
	fmt.Printf("agent_id  = %q\n", agentID)
	fmt.Printf("agent_key = %q\n", hex.EncodeToString(key))
}

func agentSetStatus(args []string, status string) {
	fs := flag.NewFlagSet("agent "+status, flag.ExitOnError)
	id := fs.String("id", "", "agent_id")
	reason := fs.String("reason", "", "reason (recorded on revoke)")
	_ = fs.Parse(args)
	if *id == "" {
		fmt.Fprintln(os.Stderr, "agent: --id is required")
		os.Exit(2)
	}
	pg, ctx := agentStore()
	defer pg.Close()
	if err := pg.SetAgentCredentialStatus(ctx, *id, status, *reason); err != nil {
		fmt.Fprintln(os.Stderr, "agent:", err)
		os.Exit(1)
	}
	fmt.Printf("agent %s -> %s\n", *id, status)
}

func agentList() {
	pg, ctx := agentStore()
	defer pg.Close()
	creds, err := pg.ListAgentCredentials(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, "agent list:", err)
		os.Exit(1)
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(w, "AGENT_ID\tSTATUS\tTENANT\tLABEL\tENROLLED\tLAST_AUTH")
	for _, c := range creds {
		last := "-"
		if c.LastAuthAt != nil {
			last = c.LastAuthAt.Format(time.RFC3339)
		}
		tenant := c.TenantID
		if tenant == "" {
			tenant = "default"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", c.AgentID, c.Status, tenant, c.Label, c.EnrolledAt.Format("2006-01-02"), last)
	}
	_ = w.Flush()
}

func agentTokenCLI(args []string) {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: janus-server agent token <create|list|revoke> [flags]")
		os.Exit(2)
	}
	switch args[0] {
	case "create":
		fs := flag.NewFlagSet("agent token create", flag.ExitOnError)
		tenant := fs.String("tenant", "default", "tenant for enrolled credentials")
		label := fs.String("label", "", "label recorded on enrolled credentials")
		hostUUID := fs.String("host-uuid", "", "optional host binding; token only redeemable for this host_uuid")
		ttl := fs.Duration("ttl", 30*time.Minute, "token lifetime (e.g. 15m, 2h)")
		createdBy := fs.String("created-by", "cli", "operator label recorded on audit/token")
		_ = fs.Parse(args[1:])
		if *ttl <= 0 || *ttl > 30*24*time.Hour {
			fmt.Fprintln(os.Stderr, "agent token create: --ttl must be between 1s and 720h")
			os.Exit(2)
		}
		raw := make([]byte, 32)
		if _, err := rand.Read(raw); err != nil {
			fmt.Fprintln(os.Stderr, "agent token create: random:", err)
			os.Exit(1)
		}
		token := hex.EncodeToString(raw)
		sum := sha256.Sum256([]byte(token))
		now := time.Now().UTC()
		t := &store.AgentEnrollmentToken{
			TokenID:   uuid.NewString(),
			TokenHash: hex.EncodeToString(sum[:]),
			TenantID:  *tenant,
			Label:     *label,
			HostUUID:  *hostUUID,
			CreatedBy: *createdBy,
			ExpiresAt: now.Add(*ttl),
		}
		pg, ctx := agentStore()
		defer pg.Close()
		if err := pg.CreateAgentEnrollmentToken(ctx, t); err != nil {
			fmt.Fprintln(os.Stderr, "agent token create:", err)
			os.Exit(1)
		}
		fmt.Printf("# One-time enrollment token (valid until %s; only its SHA-256 hash is stored):\n", t.ExpiresAt.Format(time.RFC3339))
		fmt.Printf("token_id = %q\n", t.TokenID)
		fmt.Printf("token    = %q\n", token)
		fmt.Println("# Give the token to the agent once (JANUS_ENROLLMENT_TOKEN or enrollment_token in janus-agent.toml).")
		fmt.Println("# In per-agent auth mode the host only needs this token; it exchanges it for agent_id + agent_key.")
	case "list":
		pg, ctx := agentStore()
		defer pg.Close()
		tokens, err := pg.ListAgentEnrollmentTokens(ctx)
		if err != nil {
			fmt.Fprintln(os.Stderr, "agent token list:", err)
			os.Exit(1)
		}
		now := time.Now()
		w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(w, "TOKEN_ID\tSTATUS\tTENANT\tLABEL\tHOST\tEXPIRES\tUSED_BY")
		for _, t := range tokens {
			host := t.HostUUID
			if host == "" {
				host = "*"
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", t.TokenID, t.Status(now), t.TenantID, t.Label, host, t.ExpiresAt.Format(time.RFC3339), t.UsedByAgentID)
		}
		_ = w.Flush()
	case "revoke":
		fs := flag.NewFlagSet("agent token revoke", flag.ExitOnError)
		id := fs.String("id", "", "token_id")
		_ = fs.Parse(args[1:])
		if *id == "" {
			fmt.Fprintln(os.Stderr, "agent token revoke: --id is required")
			os.Exit(2)
		}
		pg, ctx := agentStore()
		defer pg.Close()
		if err := pg.RevokeAgentEnrollmentToken(ctx, *id); err != nil {
			fmt.Fprintln(os.Stderr, "agent token revoke:", err)
			os.Exit(1)
		}
		fmt.Printf("enrollment token %s revoked\n", *id)
	default:
		fmt.Fprintln(os.Stderr, "usage: janus-server agent token <create|list|revoke> [flags]")
		os.Exit(2)
	}
}

func agentBulkEnroll(args []string) {
	fs := flag.NewFlagSet("agent bulk-enroll", flag.ExitOnError)
	csvPath := fs.String("csv", "", "CSV file with columns host_uuid,label,tenant (header optional)")
	_ = fs.Parse(args)
	if *csvPath == "" {
		fmt.Fprintln(os.Stderr, "agent bulk-enroll: --csv is required")
		os.Exit(2)
	}
	f, err := os.Open(*csvPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "agent bulk-enroll: open:", err)
		os.Exit(1)
	}
	defer f.Close()
	reader := csv.NewReader(f)
	reader.FieldsPerRecord = -1
	rows, err := reader.ReadAll()
	if err != nil {
		fmt.Fprintln(os.Stderr, "agent bulk-enroll: parse CSV:", err)
		os.Exit(1)
	}
	master := agentMasterKey()
	pg, ctx := agentStore()
	defer pg.Close()
	out := csv.NewWriter(os.Stdout)
	_ = out.Write([]string{"host_uuid", "agent_id", "agent_key", "tenant", "label"})
	count := 0
	for i, row := range rows {
		if len(row) == 0 || strings.TrimSpace(strings.Join(row, "")) == "" {
			continue
		}
		host := strings.TrimSpace(row[0])
		if strings.EqualFold(host, "host_uuid") || strings.EqualFold(host, "host_uuid/agent") {
			continue
		}
		if host == "" {
			fmt.Fprintf(os.Stderr, "agent bulk-enroll: row %d: empty host_uuid\n", i+1)
			os.Exit(1)
		}
		label, tenant := "", "default"
		if len(row) > 1 {
			label = strings.TrimSpace(row[1])
		}
		if len(row) > 2 && strings.TrimSpace(row[2]) != "" {
			tenant = strings.TrimSpace(row[2])
		}
		agentID := uuid.NewString()
		key, err := agentauth.DeriveKey(master, agentID)
		if err != nil {
			fmt.Fprintln(os.Stderr, "agent bulk-enroll: derive key:", err)
			os.Exit(1)
		}
		if err := pg.UpsertAgentCredential(ctx, &store.AgentCredential{
			AgentID: agentID, HostUUID: host, KeyMode: "derived", Status: "active", Label: label, TenantID: tenant, EnrolledBy: "cli-bulk",
		}); err != nil {
			fmt.Fprintln(os.Stderr, "agent bulk-enroll:", err)
			os.Exit(1)
		}
		_ = out.Write([]string{host, agentID, hex.EncodeToString(key), tenant, label})
		count++
	}
	out.Flush()
	fmt.Fprintf(os.Stderr, "bulk enrolled %d agent(s)\n", count)
}

func agentRotate(args []string) {
	fs := flag.NewFlagSet("agent rotate", flag.ExitOnError)
	id := fs.String("id", "", "existing agent_id to rotate")
	revokeOld := fs.Bool("revoke-old", false, "revoke the old identity immediately (otherwise keep it active during the grace period)")
	_ = fs.Parse(args)
	if *id == "" {
		fmt.Fprintln(os.Stderr, "agent rotate: --id is required")
		os.Exit(2)
	}
	master := agentMasterKey()
	pg, ctx := agentStore()
	defer pg.Close()
	old, err := pg.GetAgentCredential(ctx, *id)
	if err != nil {
		fmt.Fprintln(os.Stderr, "agent rotate: lookup old identity:", err)
		os.Exit(1)
	}
	newID := uuid.NewString()
	key, err := agentauth.DeriveKey(master, newID)
	if err != nil {
		fmt.Fprintln(os.Stderr, "agent rotate: derive key:", err)
		os.Exit(1)
	}
	if err := pg.UpsertAgentCredential(ctx, &store.AgentCredential{
		AgentID: newID, HostUUID: old.HostUUID, KeyMode: "derived", Status: "active", Label: old.Label, TenantID: old.TenantID, EnrolledBy: "cli-rotate",
	}); err != nil {
		fmt.Fprintln(os.Stderr, "agent rotate:", err)
		os.Exit(1)
	}
	if *revokeOld {
		if err := pg.SetAgentCredentialStatus(ctx, old.AgentID, "revoked", "rotated"); err != nil {
			fmt.Fprintln(os.Stderr, "agent rotate: revoke old:", err)
			os.Exit(1)
		}
	}
	fmt.Println("# Replacement per-agent identity - update the agent credentials, then revoke the old id if still active:")
	fmt.Printf("old_agent_id = %q\n", old.AgentID)
	fmt.Printf("agent_id  = %q\n", newID)
	fmt.Printf("agent_key = %q\n", hex.EncodeToString(key))
	if !*revokeOld {
		fmt.Printf("# old identity %s remains active until you run: janus-server agent revoke --id %s --reason rotated\n", old.AgentID, old.AgentID)
	}
}
