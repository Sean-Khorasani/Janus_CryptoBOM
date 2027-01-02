package main

import (
	"context"
	"errors"
	"fmt"

	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/validation"
)

func Provider() *schema.Provider {
	return &schema.Provider{
		Schema: map[string]*schema.Schema{
			"url": {
				Type:        schema.TypeString,
				Required:    true,
				DefaultFunc: schema.EnvDefaultFunc("JANUS_URL", nil),
				Description: "Janus CryptoBOM server URL (origin, /api or /api/v1 base).",
			},
			"token": {
				Type:        schema.TypeString,
				Optional:    true,
				Sensitive:   true,
				DefaultFunc: schema.EnvDefaultFunc("JANUS_TOKEN", nil),
				Description: "Bearer JWT or jn_ API token.",
			},
			"username": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Username for login when token is not set.",
			},
			"password": {
				Type:        schema.TypeString,
				Optional:    true,
				Sensitive:   true,
				Description: "Password for login when token is not set.",
			},
			"totp_code": {
				Type:        schema.TypeString,
				Optional:    true,
				Sensitive:   true,
				Description: "Optional TOTP code for login.",
			},
			"api_prefix": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Optional API prefix override (for example /api/v1).",
			},
			"timeout_seconds": {
				Type:        schema.TypeInt,
				Optional:    true,
				Default:     30,
				Description: "HTTP timeout in seconds.",
			},
		},
		ResourcesMap: map[string]*schema.Resource{
			"janus_plugin":      resourcePlugin(),
			"janus_agent_group": resourceAgentGroup(),
		},
		DataSourcesMap: map[string]*schema.Resource{
			"janus_overview": dataSourceOverview(),
		},
		ConfigureContextFunc: configureProvider,
	}
}

func configureProvider(ctx context.Context, d *schema.ResourceData) (interface{}, diag.Diagnostics) {
	cfg := providerConfig{
		URL:            d.Get("url").(string),
		Token:          d.Get("token").(string),
		Username:       d.Get("username").(string),
		Password:       d.Get("password").(string),
		TOTPCode:       d.Get("totp_code").(string),
		APIPrefix:      d.Get("api_prefix").(string),
		TimeoutSeconds: d.Get("timeout_seconds").(int),
	}
	client, err := newJanusClient(cfg)
	if err != nil {
		return nil, diag.FromErr(err)
	}
	return client, nil
}

func dataSourceOverview() *schema.Resource {
	return &schema.Resource{
		Description: "Read Janus CryptoBOM health and posture overview.",
		ReadContext: func(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
			client := meta.(*janusClient)
			health, err := client.health(ctx)
			if err != nil {
				return diag.FromErr(err)
			}
			overview, err := client.overview(ctx)
			if err != nil {
				return diag.FromErr(err)
			}
			d.SetId("janus-overview")
			values := map[string]interface{}{
				"assets":              overview.Assets,
				"components":          overview.Components,
				"findings":            overview.Findings,
				"critical_findings":   overview.CriticalFindings,
				"high_findings":       overview.HighFindings,
				"medium_findings":     overview.MediumFindings,
				"low_findings":        overview.LowFindings,
				"open_migrations":     overview.OpenMigrations,
				"stalled_agents":      overview.StalledAgents,
				"readiness_score":     overview.ReadinessScore,
				"readiness_formula":   overview.ReadinessFormula,
				"readiness_breakdown": overview.ReadinessBreakdown,
				"algorithm_histogram": overview.AlgorithmHistogram,
				"health_status":       fmt.Sprint(health["status"]),
			}
			var diags diag.Diagnostics
			for key, value := range values {
				if err := d.Set(key, value); err != nil {
					diags = append(diags, diag.FromErr(err)...)
				}
			}
			return diags
		},
		Schema: map[string]*schema.Schema{
			"assets":              {Type: schema.TypeInt, Computed: true},
			"components":          {Type: schema.TypeInt, Computed: true},
			"findings":            {Type: schema.TypeInt, Computed: true},
			"critical_findings":   {Type: schema.TypeInt, Computed: true},
			"high_findings":       {Type: schema.TypeInt, Computed: true},
			"medium_findings":     {Type: schema.TypeInt, Computed: true},
			"low_findings":        {Type: schema.TypeInt, Computed: true},
			"open_migrations":     {Type: schema.TypeInt, Computed: true},
			"stalled_agents":      {Type: schema.TypeInt, Computed: true},
			"readiness_score":     {Type: schema.TypeInt, Computed: true},
			"readiness_formula":   {Type: schema.TypeString, Computed: true},
			"readiness_breakdown": {Type: schema.TypeMap, Elem: &schema.Schema{Type: schema.TypeInt}, Computed: true},
			"algorithm_histogram": {Type: schema.TypeMap, Elem: &schema.Schema{Type: schema.TypeInt}, Computed: true},
			"health_status":       {Type: schema.TypeString, Computed: true},
		},
	}
}

func resourcePlugin() *schema.Resource {
	return &schema.Resource{
		Description: "Manage a Janus tenant plugin registry entry.",
		CreateContext: func(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
			return savePluginResource(ctx, d, meta)
		},
		ReadContext: func(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
			return readPluginResource(ctx, d, meta)
		},
		UpdateContext: func(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
			return savePluginResource(ctx, d, meta)
		},
		DeleteContext: func(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
			client := meta.(*janusClient)
			if err := client.deletePlugin(ctx, d.Id()); err != nil {
				var apiErr *apiError
				if !errors.As(err, &apiErr) || apiErr.Status != 404 {
					return diag.FromErr(err)
				}
			}
			d.SetId("")
			return nil
		},
		Importer: &schema.ResourceImporter{StateContext: schema.ImportStatePassthroughContext},
		Schema: map[string]*schema.Schema{
			"plugin_id":        {Type: schema.TypeString, Computed: true},
			"name":             {Type: schema.TypeString, Required: true, ValidateFunc: validation.StringIsNotEmpty},
			"version":          {Type: schema.TypeString, Required: true, ValidateFunc: validation.StringIsNotEmpty},
			"description":      {Type: schema.TypeString, Optional: true, Default: ""},
			"command":          {Type: schema.TypeString, Required: true, ValidateFunc: validation.StringIsNotEmpty},
			"args":             {Type: schema.TypeList, Optional: true, Elem: &schema.Schema{Type: schema.TypeString}},
			"timeout_seconds":  {Type: schema.TypeInt, Optional: true, Default: 30, ValidateFunc: validation.IntBetween(1, 3600)},
			"max_memory_mb":    {Type: schema.TypeInt, Optional: true, Default: 512, ValidateFunc: validation.IntBetween(64, 65536)},
			"max_cpu_percent":  {Type: schema.TypeInt, Optional: true, Default: 50, ValidateFunc: validation.IntBetween(1, 100)},
			"enabled":          {Type: schema.TypeBool, Optional: true, Default: true},
			"health":           {Type: schema.TypeString, Computed: true},
			"agents_reporting": {Type: schema.TypeInt, Computed: true},
			"last_reported_at": {Type: schema.TypeString, Computed: true},
		},
	}
}

func stringListFromResource(d *schema.ResourceData, key string) []string {
	raw := d.Get(key).([]interface{})
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		out = append(out, fmt.Sprint(item))
	}
	return out
}

func pluginPayloadFromResource(d *schema.ResourceData) map[string]any {
	payload := map[string]any{
		"name":            d.Get("name").(string),
		"version":         d.Get("version").(string),
		"description":     d.Get("description").(string),
		"command":         d.Get("command").(string),
		"args":            stringListFromResource(d, "args"),
		"timeout_seconds": d.Get("timeout_seconds").(int),
		"max_memory_mb":   d.Get("max_memory_mb").(int),
		"max_cpu_percent": d.Get("max_cpu_percent").(int),
		"enabled":         d.Get("enabled").(bool),
	}
	if d.Id() != "" {
		payload["plugin_id"] = d.Id()
	}
	return payload
}

func setPluginResource(d *schema.ResourceData, p *pluginEntry) diag.Diagnostics {
	d.SetId(p.PluginID)
	values := map[string]interface{}{
		"plugin_id":        p.PluginID,
		"name":             p.Name,
		"version":          p.Version,
		"description":      p.Description,
		"command":          p.Command,
		"args":             p.Args,
		"timeout_seconds":  p.TimeoutSeconds,
		"max_memory_mb":    p.MaxMemoryMB,
		"max_cpu_percent":  p.MaxCPUPercent,
		"enabled":          p.Enabled,
		"health":           p.Health,
		"agents_reporting": p.AgentsReporting,
		"last_reported_at": p.LastReportedAt,
	}
	var diags diag.Diagnostics
	for key, value := range values {
		if err := d.Set(key, value); err != nil {
			diags = append(diags, diag.FromErr(err)...)
		}
	}
	return diags
}

func savePluginResource(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*janusClient)
	saved, err := client.savePlugin(ctx, pluginPayloadFromResource(d))
	if err != nil {
		return diag.FromErr(err)
	}
	diags := setPluginResource(d, saved)
	return append(diags, readPluginResource(ctx, d, meta)...)
}

func readPluginResource(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*janusClient)
	plugins, err := client.listPlugins(ctx)
	if err != nil {
		return diag.FromErr(err)
	}
	for i := range plugins {
		if plugins[i].PluginID == d.Id() {
			return setPluginResource(d, &plugins[i])
		}
	}
	d.SetId("")
	return nil
}

func resourceAgentGroup() *schema.Resource {
	listField := func(desc string) *schema.Schema {
		return &schema.Schema{
			Type:        schema.TypeList,
			Optional:    true,
			Elem:        &schema.Schema{Type: schema.TypeString},
			Description: desc,
		}
	}
	return &schema.Resource{
		Description: "Manage a Janus tenant agent group.",
		CreateContext: func(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
			return saveAgentGroupResource(ctx, d, meta)
		},
		ReadContext: func(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
			return readAgentGroupResource(ctx, d, meta)
		},
		UpdateContext: func(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
			return saveAgentGroupResource(ctx, d, meta)
		},
		DeleteContext: func(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
			client := meta.(*janusClient)
			if err := client.deleteAgentGroup(ctx, d.Id()); err != nil {
				var apiErr *apiError
				if !errors.As(err, &apiErr) || apiErr.Status != 404 {
					return diag.FromErr(err)
				}
			}
			d.SetId("")
			return nil
		},
		Importer: &schema.ResourceImporter{StateContext: schema.ImportStatePassthroughContext},
		Schema: map[string]*schema.Schema{
			"group_id":                {Type: schema.TypeString, Computed: true},
			"name":                    {Type: schema.TypeString, Required: true, ValidateFunc: validation.StringIsNotEmpty},
			"description":             {Type: schema.TypeString, Optional: true, Default: ""},
			"priority":                {Type: schema.TypeInt, Optional: true, Default: 100, ValidateFunc: validation.IntBetween(1, 1000)},
			"enabled":                 {Type: schema.TypeBool, Optional: true, Default: true},
			"profile_id":              {Type: schema.TypeString, Optional: true, Default: ""},
			"match_tags":              listField("Dynamic tag selectors."),
			"match_business_services": listField("Dynamic business-service selectors."),
			"match_criticalities":     listField("Dynamic criticality selectors."),
			"match_os":                listField("Dynamic OS substring selectors."),
			"static_host_uuids":       listField("Static host UUID members."),
		},
	}
}

func agentGroupPayloadFromResource(d *schema.ResourceData) map[string]any {
	payload := map[string]any{
		"name":                    d.Get("name").(string),
		"description":             d.Get("description").(string),
		"priority":                d.Get("priority").(int),
		"enabled":                 d.Get("enabled").(bool),
		"profile_id":              d.Get("profile_id").(string),
		"match_tags":              stringListFromResource(d, "match_tags"),
		"match_business_services": stringListFromResource(d, "match_business_services"),
		"match_criticalities":     stringListFromResource(d, "match_criticalities"),
		"match_os":                stringListFromResource(d, "match_os"),
		"static_host_uuids":       stringListFromResource(d, "static_host_uuids"),
	}
	if d.Id() != "" {
		payload["group_id"] = d.Id()
	}
	return payload
}

func setAgentGroupResource(d *schema.ResourceData, g *agentGroup) diag.Diagnostics {
	d.SetId(g.GroupID)
	values := map[string]interface{}{
		"group_id":                g.GroupID,
		"name":                    g.Name,
		"description":             g.Description,
		"priority":                g.Priority,
		"enabled":                 g.Enabled,
		"profile_id":              g.ProfileID,
		"match_tags":              g.MatchTags,
		"match_business_services": g.MatchBusinessServices,
		"match_criticalities":     g.MatchCriticalities,
		"match_os":                g.MatchOS,
		"static_host_uuids":       g.StaticHostUUIDs,
	}
	var diags diag.Diagnostics
	for key, value := range values {
		if err := d.Set(key, value); err != nil {
			diags = append(diags, diag.FromErr(err)...)
		}
	}
	return diags
}

func saveAgentGroupResource(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*janusClient)
	saved, err := client.saveAgentGroup(ctx, agentGroupPayloadFromResource(d))
	if err != nil {
		return diag.FromErr(err)
	}
	diags := setAgentGroupResource(d, saved)
	return append(diags, readAgentGroupResource(ctx, d, meta)...)
}

func readAgentGroupResource(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*janusClient)
	groups, err := client.listAgentGroups(ctx)
	if err != nil {
		return diag.FromErr(err)
	}
	for i := range groups {
		if groups[i].GroupID == d.Id() {
			return setAgentGroupResource(d, &groups[i])
		}
	}
	d.SetId("")
	return nil
}
