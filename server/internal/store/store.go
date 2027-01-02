package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/janus-cbom/janus/server/internal/crisis"
	"github.com/janus-cbom/janus/server/internal/metrics"
	"github.com/janus-cbom/janus/server/internal/oidc"
	"github.com/janus-cbom/janus/server/internal/pb"
	"github.com/janus-cbom/janus/server/internal/readiness"
	"github.com/janus-cbom/janus/server/internal/samlsp"
	"github.com/janus-cbom/janus/server/internal/scanconfig"
)

type Store interface {
	EnsureSchema(context.Context) error
	Ping(context.Context) error
	PoolStat() PoolStats
	FindingSeverityStatusCounts(ctx context.Context) ([]FindingStatusCount, error)
	GetCredentialOverride(ctx context.Context, username string) ([]byte, time.Time, bool, error)
	SetCredentialOverride(ctx context.Context, username string, passwordHash []byte) (time.Time, error)
	ListCredentialOverrides(ctx context.Context) (map[string]time.Time, error)
	// IssueWSTicket stores a short-lived single-use WebSocket ticket in the shared
	// database so any replica behind a load balancer can redeem it. ConsumeWSTicket
	// atomically deletes and returns the ticket's identity if it has not expired.
	IssueWSTicket(ctx context.Context, ticketID, username, role, tenant string, expires time.Time) error
	ConsumeWSTicket(ctx context.Context, ticketID string, now time.Time) (username, role, tenant string, ok bool, err error)
	UpsertAgent(context.Context, *pb.AgentRegistration, string, string) error
	InsertTelemetry(context.Context, *pb.CbomTelemetryPayload) error
	InsertMigrationCommand(context.Context, *pb.MigrationCommand) error
	InsertMigrationCommandWithApproval(ctx context.Context, cmd *pb.MigrationCommand, tenantID string, requiredApprovals int, requestedBy, changeTicket string) (string, error)
	GetMigrationApprovalPolicy(ctx context.Context, tenantID string) (*MigrationApprovalPolicy, error)
	UpsertMigrationApprovalPolicy(ctx context.Context, policy *MigrationApprovalPolicy) (*MigrationApprovalPolicy, error)
	DeleteMigrationApprovalPolicy(ctx context.Context, tenantID string) (bool, error)
	GetMigrationCommandApproval(ctx context.Context, tenantID, commandID string) (*MigrationCommandApprovalView, error)
	ListMigrationCommandApprovals(ctx context.Context, tenantID, statusFilter string) ([]MigrationCommandApprovalView, error)
	DecideMigrationCommandApproval(ctx context.Context, tenantID, commandID, decision, actor, note string, decidedAt time.Time) (*MigrationCommandApprovalView, error)
	GetMigrationCommandDashboard(ctx context.Context, tenantID string, now time.Time) (*MigrationCommandDashboard, error)
	CreateCrisisPlan(ctx context.Context, plan *crisis.Plan) error
	GetCrisisPlan(ctx context.Context, tenantID, planID string) (*crisis.Plan, error)
	ListCrisisPlans(ctx context.Context, tenantID string) ([]crisis.Plan, error)
	UpdateCrisisPlanStatus(ctx context.Context, tenantID, planID, status string, now time.Time) (*crisis.Plan, error)
	SetCrisisPlanContainment(ctx context.Context, tenantID, planID, policyVersion, previousVersion, actor string, now time.Time) (*crisis.Plan, error)
	SetCrisisPlanTrafficBlocks(ctx context.Context, tenantID, planID string, blocks []crisis.TrafficBlock) (*crisis.Plan, error)
	ListActiveCrisisTrafficBlocks(ctx context.Context, tenantID string) ([]crisis.TrafficBlock, error)
	UpdateCrisisAction(ctx context.Context, tenantID, planID, actionID, status, commandID, caseID, lastError string) (*crisis.Action, error)
	UpdateCrisisActionVerification(ctx context.Context, tenantID, planID, actionID, status, lastError, note, actor string, now time.Time) (*crisis.Action, error)
	ListCrisisPlansDueVerification(ctx context.Context, cutoff time.Time) ([]CrisisPlanRef, error)
	CreateCrisisDrill(ctx context.Context, d *CrisisDrill) error
	ListCrisisDrills(ctx context.Context, tenantID string, limit int) ([]CrisisDrill, error)
	GetCrisisDrill(ctx context.Context, tenantID, drillID string) (*CrisisDrill, error)
	ListCrisisTriggerRules(ctx context.Context, tenantID string) ([]CrisisTriggerRule, error)
	GetCrisisTriggerRule(ctx context.Context, tenantID, ruleID string) (*CrisisTriggerRule, error)
	UpsertCrisisTriggerRuleForTenant(ctx context.Context, tenantID string, r *CrisisTriggerRule) error
	DeleteCrisisTriggerRule(ctx context.Context, tenantID, ruleID string) (bool, error)
	ListDueCrisisTriggerRules(ctx context.Context, now time.Time) ([]CrisisTriggerRule, error)
	MarkCrisisTriggerFired(ctx context.Context, tenantID, ruleID, planID string, now time.Time) error
	CreateCrisisNarrative(ctx context.Context, n *CrisisNarrativeRecord) error
	GetCrisisNarrative(ctx context.Context, tenantID, narrativeID string) (*CrisisNarrativeRecord, error)
	ListCrisisNarratives(ctx context.Context, tenantID, planID string, limit int) ([]CrisisNarrativeRecord, error)
	ReviewCrisisNarrative(ctx context.Context, tenantID, narrativeID, decision, note, actor string, now time.Time) (*CrisisNarrativeRecord, error)
	EditCrisisNarrative(ctx context.Context, tenantID, narrativeID string, report json.RawMessage, editedBy, note string, now time.Time) (*CrisisNarrativeRecord, error)
	ListCrisisNarrativeRevisions(ctx context.Context, tenantID, narrativeID string, limit int) ([]CrisisNarrativeRevision, error)
	CrisisResponseMetrics(ctx context.Context) ([]CrisisTenantMetrics, error)
	CrisisPortfolio(ctx context.Context, tenantID string, now time.Time) (*CrisisPortfolio, error)
	GetMigrationByCommandID(ctx context.Context, tenantID, commandID string) (*Migration, error)
	ListSuggestionsForTenant(ctx context.Context, tenantID string) ([]LLMSuggestion, error)
	DrainMigrationCommands(context.Context, string) ([]*pb.MigrationCommand, error)
	MarkMigrationCommandDelivered(context.Context, string) error
	RequeueMigrationCommands(context.Context, string) error
	UpdateMigrationStatus(context.Context, *pb.MigrationStatusReport) error
	Overview(context.Context, string) (*Overview, error)
	Assets(context.Context, string) ([]Asset, error)
	AssetsPaginated(context.Context, FleetQueryParams) ([]Asset, int64, error)
	OperationalMetrics(context.Context) (*OperationalMetrics, error)
	AgentByID(context.Context, string) (*Asset, error)
	AssetTenant(context.Context, string) (string, error)
	FindingTenant(ctx context.Context, findingID string) (string, error)
	FindingDepartmentID(ctx context.Context, findingID string) (string, error)
	ScanRuns(context.Context, ScanQueryParams) ([]ScanRun, int64, error)
	ConnectionHistory(context.Context, string, QueryParams) ([]ConnectionSession, int64, error)
	ReportFindings(context.Context, string, QueryParams) ([]Finding, int64, error)
	EnqueueAgentCommand(context.Context, *pb.MigrationCommand) error
	DrainAgentCommands(context.Context, string) ([]*pb.MigrationCommand, error)
	ClaimAgentCommands(context.Context, string) ([]*pb.MigrationCommand, error)
	MarkAgentCommandDelivered(context.Context, string) error
	MarkAgentCommandExecuting(context.Context, string) error
	AckAgentCommand(context.Context, string, string, bool, string) error
	AgentCommand(context.Context, string, string) (*AgentCommand, error)
	GetAgentScanConfig(context.Context, string) (*AgentScanConfig, error)
	UpdateAgentScanConfig(context.Context, *AgentScanConfig) error
	DeleteAgentScanConfig(context.Context, string) error
	AckAgentScanConfig(context.Context, string, int64, string) error
	Components(context.Context, int, string) ([]Component, error)
	Findings(context.Context, int, string) ([]Finding, error)
	FindingsPaginated(ctx context.Context, params QueryParams) ([]Finding, int64, error)
	ComponentsPaginated(ctx context.Context, params QueryParams) ([]Component, int64, error)
	UpdateFindingStatus(ctx context.Context, findingID, status, updatedBy string) error
	Migrations(context.Context, string) ([]Migration, error)
	GetLatestConfigHash(ctx context.Context, hostUUID, configPath string) (string, error)
	UpdateAgentHeartbeat(ctx context.Context, hb *AgentHeartbeat) error
	GetFleetConfig(ctx context.Context) (*FleetConfig, error)
	UpdateFleetConfig(ctx context.Context, fc *FleetConfig) error
	GetFleetConfigForTenant(ctx context.Context, tenantID string) (*FleetConfig, error)
	UpdateFleetConfigForTenant(ctx context.Context, tenantID string, fc *FleetConfig) error
	GetRetentionPolicyForTenant(ctx context.Context, tenantID string) (*RetentionPolicy, error)
	UpdateRetentionPolicyForTenant(ctx context.Context, tenantID string, rp *RetentionPolicy) error
	GetReadinessConfig(ctx context.Context, tenantID string) (*readiness.Config, error)
	UpdateReadinessConfig(ctx context.Context, tenantID string, cfg *readiness.Config, updatedBy string) error
	GetOIDCConfig(ctx context.Context, tenantID string) (*oidc.Config, error)
	UpdateOIDCConfig(ctx context.Context, tenantID string, cfg *oidc.Config, updatedBy string) error
	DeleteOIDCConfig(ctx context.Context, tenantID string) error
	CreateOIDCAuthState(ctx context.Context, state *OIDCAuthState) error
	ConsumeOIDCAuthState(ctx context.Context, stateHash string, now time.Time) (*OIDCAuthState, error)
	ProvisionOIDCUser(ctx context.Context, tenantID, issuer, subject, email, displayName, role string) (*LocalUser, error)
	GetSAMLConfig(ctx context.Context, tenantID string) (*samlsp.Config, error)
	UpdateSAMLConfig(ctx context.Context, tenantID string, cfg *samlsp.Config, updatedBy string) error
	DeleteSAMLConfig(ctx context.Context, tenantID string) error
	CreateSAMLAuthState(ctx context.Context, state *SAMLAuthState) error
	ConsumeSAMLAuthState(ctx context.Context, stateHash string, now time.Time) (*SAMLAuthState, error)
	ProvisionSAMLUser(ctx context.Context, tenantID, issuer, subject, email, displayName, role string) (*LocalUser, error)
	PurgeOldTelemetryForTenant(ctx context.Context, tenantID string, days int) (int64, error)
	GetConfigProfilesForTenant(ctx context.Context, tenantID string) ([]ConfigProfile, error)
	CreateConfigProfileForTenant(ctx context.Context, tenantID string, cp *ConfigProfile) error
	DeleteConfigProfileForTenant(ctx context.Context, tenantID, profileID string) error
	GetAgentProfileMappingsForTenant(ctx context.Context, tenantID string) ([]AgentProfileMapping, error)
	MapAgentToProfileForTenant(ctx context.Context, tenantID, hostUUID, profileID string) error
	ListAgentGroupsForTenant(ctx context.Context, tenantID string) ([]AgentGroup, error)
	GetAgentGroupForTenant(ctx context.Context, tenantID, groupID string) (*AgentGroup, error)
	CreateAgentGroupForTenant(ctx context.Context, tenantID string, g *AgentGroup) error
	DeleteAgentGroupForTenant(ctx context.Context, tenantID, groupID string) (bool, error)
	ListAgentGroupMembersForTenant(ctx context.Context, tenantID, groupID string) ([]AgentGroupMember, error)
	CreateAgentBulkOperation(ctx context.Context, tenantID string, op *AgentBulkOperation) error
	GetAgentBulkOperation(ctx context.Context, tenantID, operationID string) (*AgentBulkOperation, error)
	ListAgentBulkOperations(ctx context.Context, tenantID string, limit int) ([]AgentBulkOperation, error)
	RollbackAgentBulkOperation(ctx context.Context, tenantID, operationID, actor string, now time.Time) (*AgentBulkOperation, error)
	QuarantineAgent(ctx context.Context, tenantID, hostUUID, reason, actor string, now time.Time) error
	ReleaseAgentQuarantine(ctx context.Context, tenantID, hostUUID, actor string, now time.Time) (bool, error)
	ActiveAgentQuarantine(ctx context.Context, hostUUID string) (bool, string, error)
	ListAgentHealthForTenant(ctx context.Context, tenantID string, since time.Time) ([]AgentHealthSnapshot, error)
	ListPluginRegistryForTenant(ctx context.Context, tenantID string) ([]PluginRegistryEntry, error)
	GetPluginRegistryEntryForTenant(ctx context.Context, tenantID, pluginID string) (*PluginRegistryEntry, error)
	UpsertPluginRegistryEntryForTenant(ctx context.Context, tenantID string, e *PluginRegistryEntry) error
	DeletePluginRegistryEntryForTenant(ctx context.Context, tenantID, pluginID string) (bool, error)
	ListAgentlessCredentialsForTenant(ctx context.Context, tenantID string) ([]AgentlessCredential, error)
	GetAgentlessCredentialForTenant(ctx context.Context, tenantID, credentialID string) (*AgentlessCredential, error)
	UpsertAgentlessCredentialForTenant(ctx context.Context, tenantID string, c *AgentlessCredential) error
	DeleteAgentlessCredentialForTenant(ctx context.Context, tenantID, credentialID string) (bool, error)
	ListAgentlessTargetsForTenant(ctx context.Context, tenantID string) ([]AgentlessTarget, error)
	GetAgentlessTargetForTenant(ctx context.Context, tenantID, targetID string) (*AgentlessTarget, error)
	UpsertAgentlessTargetForTenant(ctx context.Context, tenantID string, t *AgentlessTarget) error
	DeleteAgentlessTargetForTenant(ctx context.Context, tenantID, targetID string) (bool, error)
	ListAgentlessSchedulesForTenant(ctx context.Context, tenantID string) ([]AgentlessSchedule, error)
	GetAgentlessScheduleForTenant(ctx context.Context, tenantID, scheduleID string) (*AgentlessSchedule, error)
	UpsertAgentlessScheduleForTenant(ctx context.Context, tenantID string, s *AgentlessSchedule) error
	DeleteAgentlessScheduleForTenant(ctx context.Context, tenantID, scheduleID string) (bool, error)
	CreateAgentlessScanJob(ctx context.Context, tenantID string, j *AgentlessScanJob) error
	ListAgentlessScanJobsForTenant(ctx context.Context, tenantID string, limit int) ([]AgentlessScanJob, error)
	GetAgentlessScanJobForTenant(ctx context.Context, tenantID, jobID string) (*AgentlessScanJob, error)
	RunDueAgentlessSchedules(ctx context.Context, now time.Time) (int, error)
	ClaimNextAgentlessJob(ctx context.Context) (*AgentlessScanJob, error)
	FinishAgentlessJob(ctx context.Context, jobID, status, output, errMsg string) error
	AgentGroupIDsForHost(ctx context.Context, tenantID, hostUUID string) ([]string, error)
	GetAuditLogs(ctx context.Context) ([]AuditLog, error)
	ListAuditLogsByTenant(ctx context.Context, tenantID string, limit int) ([]AuditLog, error)
	ListAuditLogsByTenantPage(ctx context.Context, tenantID string, limit int, cursor *AuditLogCursor) ([]AuditLog, int64, error)
	InsertAuditLog(ctx context.Context, al *AuditLog) error
	VerifyAuditChain(ctx context.Context) (*AuditChainResult, error)
	GetAgentCredential(ctx context.Context, agentID string) (*AgentCredential, error)
	UpsertAgentCredential(ctx context.Context, c *AgentCredential) error
	SetAgentCredentialStatus(ctx context.Context, agentID, status, reason string) error
	ListAgentCredentials(ctx context.Context) ([]AgentCredential, error)
	TouchAgentCredential(ctx context.Context, agentID string) error
	GetLocalUser(ctx context.Context, username string) (*LocalUser, error)
	UpsertLocalUser(ctx context.Context, u *LocalUser) error
	SetLocalUserMFA(ctx context.Context, username, secret string, enabled bool) error
	DeleteLocalUser(ctx context.Context, username string) error
	ListLocalUsers(ctx context.Context, tenantID string) ([]LocalUser, error)
	ListPermissionGroups(ctx context.Context, tenantID string) ([]PermissionGroup, error)
	GetPermissionGroup(ctx context.Context, tenantID, groupID string) (*PermissionGroup, error)
	CreatePermissionGroup(ctx context.Context, g *PermissionGroup) (*PermissionGroup, error)
	UpdatePermissionGroup(ctx context.Context, g *PermissionGroup) (*PermissionGroup, error)
	DeletePermissionGroup(ctx context.Context, tenantID, groupID string) (bool, error)
	CountPermissionGroupsForDepartment(ctx context.Context, tenantID, departmentID string) (int, error)
	CountLocalUsersWithPermissionGroup(ctx context.Context, tenantID, groupID string) (int, error)
	ListLocalUsersByPermissionGroup(ctx context.Context, tenantID, groupID string) ([]LocalUser, error)
	CreateBreakGlassAccount(ctx context.Context, b *BreakGlassAccount) error
	GetBreakGlassAccount(ctx context.Context, username string) (*BreakGlassAccount, error)
	ListBreakGlassAccounts(ctx context.Context, tenantID string) ([]BreakGlassAccount, error)
	RevokeBreakGlassAccount(ctx context.Context, tenantID, username string, revokedAt time.Time) (bool, error)
	ListTenantMembershipsForTenant(ctx context.Context, tenantID string) ([]TenantMembership, error)
	ListTenantMembershipsForUser(ctx context.Context, username string) ([]TenantMembership, error)
	GetTenantMembership(ctx context.Context, username, tenantID string) (*TenantMembership, error)
	UpsertTenantMembership(ctx context.Context, m *TenantMembership, updatedBy string) (*TenantMembership, error)
	DeleteTenantMembership(ctx context.Context, tenantID, username string) (bool, error)
	GetSCIMProfile(ctx context.Context, username string) (*SCIMProfile, error)
	ListSCIMProfilesForTenant(ctx context.Context, tenantID string) (map[string]SCIMProfile, error)
	UpsertSCIMProfile(ctx context.Context, p *SCIMProfile) error
	RecordLoginFailure(ctx context.Context, username string, maxAttempts int, lockDuration time.Duration) (time.Time, error)
	RecordLoginSuccess(ctx context.Context, username string) error
	CreateAPIToken(ctx context.Context, t *APIToken) error
	GetAPITokenByHash(ctx context.Context, tokenHash string) (*APIToken, error)
	ListAPITokens(ctx context.Context, tenantID string) ([]APIToken, error)
	RotateAPIToken(ctx context.Context, tokenID, tenantID, newHash, newPrefix string) (*APIToken, error)
	RevokeAPIToken(ctx context.Context, tokenID, tenantID string) (bool, error)
	UpdateAPITokenRateLimit(ctx context.Context, tenantID, tokenID string, limit int) (*APIToken, error)
	TouchAPIToken(ctx context.Context, tokenID string) error
	CreateOAuthClient(ctx context.Context, c *OAuthClient) error
	ListOAuthClients(ctx context.Context, tenantID string) ([]OAuthClient, error)
	GetOAuthClientByID(ctx context.Context, clientID string) (*OAuthClient, error)
	RevokeOAuthClient(ctx context.Context, tenantID, clientID string) (bool, error)
	TouchOAuthClient(ctx context.Context, clientID string) error
	CountAPITokensForTenant(ctx context.Context, tenantID string) (int, error)
	CountAPITokensWithPermissionGroup(ctx context.Context, tenantID, groupID string) (int, error)
	CountLocalUsersForTenant(ctx context.Context, tenantID string) (int, error)
	GetTenantSettings(ctx context.Context, tenantID string) (*TenantSettings, error)
	UpsertTenantSettings(ctx context.Context, tenantID string, s *TenantSettings, updatedBy string) error
	GetTenantPolicyState(ctx context.Context, tenantID string) (*TenantPolicyState, error)
	SetTenantPolicyState(ctx context.Context, tenantID, activeVersion, updatedBy string) error
	SetTenantPolicySchedule(ctx context.Context, tenantID, version string, effectiveAt time.Time, updatedBy string) error
	ApplyDueTenantPolicySchedules(ctx context.Context, now time.Time) ([]TenantPolicyState, error)
	GetTenantPolicyGitConfig(ctx context.Context, tenantID string) (*TenantPolicyGitConfig, error)
	UpsertTenantPolicyGitConfig(ctx context.Context, c *TenantPolicyGitConfig) (*TenantPolicyGitConfig, error)
	DeleteTenantPolicyGitConfig(ctx context.Context, tenantID string) (bool, error)
	RecordTenantPolicyGitSync(ctx context.Context, tenantID, status, errMsg, commitSHA, proposalID string, syncedAt time.Time) error
	RecordTenantPolicyGitWriteback(ctx context.Context, tenantID, state, contextName, sha, errMsg string, at time.Time) error
	GetTenantCMDBConfig(ctx context.Context, tenantID string) (*TenantCMDBConfig, error)
	UpsertTenantCMDBConfig(ctx context.Context, c *TenantCMDBConfig) (*TenantCMDBConfig, error)
	DeleteTenantCMDBConfig(ctx context.Context, tenantID string) (bool, error)
	RecordTenantCMDBSync(ctx context.Context, tenantID, status, errMsg string, matched, updated, unmatched, skipped int, syncedAt time.Time) error
	GetTenantPKIConfig(ctx context.Context, tenantID string) (*TenantPKIConfig, error)
	UpsertTenantPKIConfig(ctx context.Context, c *TenantPKIConfig) (*TenantPKIConfig, error)
	DeleteTenantPKIConfig(ctx context.Context, tenantID string) (bool, error)
	RecordTenantPKIIssue(ctx context.Context, tenantID, status, errMsg, serial, commonName string, issuedAt time.Time) error
	RecordTenantPKIInventorySync(ctx context.Context, tenantID, status, errMsg string, count int, syncedAt time.Time) error
	ReplaceTenantPKICertificates(ctx context.Context, tenantID, provider string, certs []TenantPKICertificate, syncedAt time.Time) error
	ListTenantPKICertificates(ctx context.Context, tenantID, provider string) ([]TenantPKICertificate, error)
	GetTenantKMSConfig(ctx context.Context, tenantID string) (*TenantKMSConfig, error)
	UpsertTenantKMSConfig(ctx context.Context, c *TenantKMSConfig) (*TenantKMSConfig, error)
	DeleteTenantKMSConfig(ctx context.Context, tenantID string) (bool, error)
	RecordTenantKMSSync(ctx context.Context, tenantID, status, errMsg string, count int, syncedAt time.Time) error
	ReplaceTenantKMSKeys(ctx context.Context, tenantID, provider string, keys []TenantKMSKey, syncedAt time.Time) error
	ListTenantKMSKeys(ctx context.Context, tenantID, provider string) ([]TenantKMSKey, error)
	ListTenantPolicyProfiles(ctx context.Context, tenantID string) ([]TenantPolicyProfile, error)
	GetTenantPolicyProfile(ctx context.Context, tenantID, version string) (*TenantPolicyProfile, error)
	UpsertTenantPolicyProfile(ctx context.Context, tenantID, version, profileJSON, updatedBy string) error
	SaveTenantPolicyProfileRevision(ctx context.Context, tenantID, version, profileJSON, updatedBy, action string) error
	ListTenantPolicyRevisions(ctx context.Context, tenantID, version string) ([]TenantPolicyRevision, error)
	GetTenantPolicyRevision(ctx context.Context, tenantID, version string, revisionID int64) (*TenantPolicyRevision, error)
	CreateTenantPolicyProposal(ctx context.Context, p *TenantPolicyProposal) (*TenantPolicyProposal, error)
	ListTenantPolicyProposals(ctx context.Context, tenantID, version, status string) ([]TenantPolicyProposal, error)
	GetTenantPolicyProposal(ctx context.Context, tenantID, version, proposalID string) (*TenantPolicyProposal, error)
	DecideTenantPolicyProposal(ctx context.Context, tenantID, version, proposalID, decision, actor, note string) (*TenantPolicyProposal, error)
	LatestTelemetryForTenant(ctx context.Context, tenantID string, limit int) ([]*pb.CbomTelemetryPayload, error)
	DeleteTenantPolicyProfile(ctx context.Context, tenantID, version string) error
	ListMitigationWindows(ctx context.Context, tenantID string, from, to *time.Time) ([]MitigationWindow, error)
	CreateMitigationWindow(ctx context.Context, w *MitigationWindow) (*MitigationWindow, error)
	DeleteMitigationWindow(ctx context.Context, tenantID, windowID string) (bool, error)
	ListRiskRegisterEntries(ctx context.Context, tenantID string, filter RiskRegisterFilter) ([]RiskRegisterEntry, error)
	GetRiskRegisterEntry(ctx context.Context, tenantID, entryID string) (*RiskRegisterEntry, error)
	CreateRiskRegisterEntry(ctx context.Context, e *RiskRegisterEntry) (*RiskRegisterEntry, error)
	UpdateRiskRegisterEntry(ctx context.Context, e *RiskRegisterEntry) (*RiskRegisterEntry, error)
	DeleteRiskRegisterEntry(ctx context.Context, tenantID, entryID string) (bool, error)
	ListCustomDashboards(ctx context.Context, tenantID string) ([]CustomDashboard, error)
	GetCustomDashboard(ctx context.Context, tenantID, dashboardID string) (*CustomDashboard, error)
	CreateCustomDashboard(ctx context.Context, d *CustomDashboard) (*CustomDashboard, error)
	UpdateCustomDashboard(ctx context.Context, d *CustomDashboard) (*CustomDashboard, error)
	DeleteCustomDashboard(ctx context.Context, tenantID, dashboardID string) (bool, error)
	ListSOCCases(ctx context.Context, tenantID string, filter SOCCaseFilter) ([]SOCCase, error)
	CountSOCCases(ctx context.Context, tenantID string, filter SOCCaseFilter) (int64, error)
	GetSOCCase(ctx context.Context, tenantID, caseID string) (*SOCCase, error)
	CreateSOCCase(ctx context.Context, c *SOCCase) (*SOCCase, error)
	UpdateSOCCase(ctx context.Context, c *SOCCase) (*SOCCase, error)
	DeleteSOCCase(ctx context.Context, tenantID, caseID string) (bool, error)
	BulkUpdateSOCCases(ctx context.Context, tenantID string, caseIDs []string, patch SOCCaseBulkPatch, actor string) ([]SOCCase, error)
	DecideSOCCase(ctx context.Context, tenantID, caseID, decision, actor, note string, decidedAt time.Time) (*SOCCase, error)
	DecideSOCCaseWithPolicy(ctx context.Context, tenantID, caseID, decision, actor, note string, decidedAt time.Time, requiredApprovals int) (*SOCCase, int, error)
	GetCaseApprovalPolicy(ctx context.Context, tenantID string) (*CaseApprovalPolicy, error)
	UpsertCaseApprovalPolicy(ctx context.Context, policy *CaseApprovalPolicy) (*CaseApprovalPolicy, error)
	DeleteCaseApprovalPolicy(ctx context.Context, tenantID string) (bool, error)
	DeleteCaseApprovals(ctx context.Context, tenantID, caseID string) error
	MergeSOCCase(ctx context.Context, tenantID, sourceCaseID, targetCaseID, actor string, mergedAt time.Time) (*SOCCase, *SOCCase, error)
	ClaimOverdueSOCCases(ctx context.Context, now, olderThan time.Time, limit int) ([]SOCCase, error)
	ListCaseSLAPolicies(ctx context.Context, tenantID string) ([]CaseSLAPolicy, error)
	GetCaseSLAPolicy(ctx context.Context, tenantID, priority string) (*CaseSLAPolicy, error)
	UpsertCaseSLAPolicy(ctx context.Context, p *CaseSLAPolicy) (*CaseSLAPolicy, error)
	DeleteCaseSLAPolicy(ctx context.Context, tenantID, priority string) (bool, error)
	ListCaseEvidence(ctx context.Context, tenantID, caseID string) ([]CaseEvidence, error)
	CreateCaseEvidence(ctx context.Context, e *CaseEvidence) (*CaseEvidence, error)
	DeleteCaseEvidence(ctx context.Context, tenantID, evidenceID string) (bool, error)
	ListCaseComments(ctx context.Context, tenantID, caseID string) ([]CaseComment, error)
	CreateCaseComment(ctx context.Context, c *CaseComment) (*CaseComment, error)
	ListCaseWatchers(ctx context.Context, tenantID, caseID string) ([]CaseWatcher, error)
	AddCaseWatcher(ctx context.Context, w *CaseWatcher) (bool, error)
	RemoveCaseWatcher(ctx context.Context, tenantID, caseID, username string) (bool, error)
	ListCaseAssignmentRules(ctx context.Context, tenantID string) ([]CaseAssignmentRule, error)
	GetCaseAssignmentRule(ctx context.Context, tenantID, queue string) (*CaseAssignmentRule, error)
	UpsertCaseAssignmentRule(ctx context.Context, rule *CaseAssignmentRule) (*CaseAssignmentRule, error)
	DeleteCaseAssignmentRule(ctx context.Context, tenantID, queue string) (bool, error)
	NextCaseAssignment(ctx context.Context, tenantID, queue string) (string, bool, error)
	AssignSOCCase(ctx context.Context, tenantID, caseID, assignee, actor string) (*SOCCase, error)
	BeginIdempotencyKey(ctx context.Context, tenantID, keyHash, method, path, requestHash string, now time.Time, ttl time.Duration) (*IdempotencyRecord, string, error)
	CompleteIdempotencyKey(ctx context.Context, tenantID, keyHash string, statusCode int, responseBody []byte, contentType string) error
	ReleaseIdempotencyKey(ctx context.Context, tenantID, keyHash string) error
	ListCaseTicketLinks(ctx context.Context, tenantID, caseID string) ([]CaseTicketLink, error)
	GetCaseTicketLink(ctx context.Context, tenantID, caseID, linkID string) (*CaseTicketLink, error)
	CreateCaseTicketLink(ctx context.Context, l *CaseTicketLink) (*CaseTicketLink, error)
	UpdateCaseTicketLinkSync(ctx context.Context, tenantID, caseID, linkID, status, category, externalURL, syncError string, syncedAt time.Time) (*CaseTicketLink, error)
	DeleteCaseTicketLink(ctx context.Context, tenantID, caseID, linkID string) (bool, error)
	ClaimDueCaseTicketLinks(ctx context.Context, olderThan time.Time, limit int) ([]CaseTicketLink, error)
	GetTenantLDAPConfig(ctx context.Context, tenantID string) (*TenantLDAPConfig, error)
	UpsertTenantLDAPConfig(ctx context.Context, c *TenantLDAPConfig) (*TenantLDAPConfig, error)
	DeleteTenantLDAPConfig(ctx context.Context, tenantID string) (bool, error)
	RecordTenantLDAPSync(ctx context.Context, tenantID, status, errMsg string, created, updated, disabled, skipped, seen int, syncedAt time.Time) error
	UpsertLDAPUser(ctx context.Context, tenantID string, profile *LDAPUserProfile, role string) (bool, error)
	DisableLDAPUsersNotIn(ctx context.Context, tenantID string, keep []string) ([]string, error)
	FindMissingTenantFindingIDs(ctx context.Context, tenantID string, ids []string) ([]string, error)
	FindFindingIDsOutsideDepartments(ctx context.Context, tenantID string, ids, departmentIDs []string) ([]string, error)
	CaseInDepartmentScope(ctx context.Context, tenantID, caseID string, departmentIDs []string) (bool, error)
	ListDepartments(ctx context.Context, tenantID string) ([]Department, error)
	GetDepartment(ctx context.Context, tenantID, departmentID string) (*Department, error)
	CreateDepartment(ctx context.Context, d *Department) (*Department, error)
	UpdateDepartment(ctx context.Context, d *Department) (*Department, error)
	DeleteDepartment(ctx context.Context, tenantID, departmentID string) (bool, error)
	CreateAgentEnrollmentToken(ctx context.Context, t *AgentEnrollmentToken) error
	ListAgentEnrollmentTokens(ctx context.Context) ([]AgentEnrollmentToken, error)
	ListAgentEnrollmentTokensForTenant(ctx context.Context, tenantID string) ([]AgentEnrollmentToken, error)
	RevokeAgentEnrollmentToken(ctx context.Context, tokenID string) error
	RevokeAgentEnrollmentTokenForTenant(ctx context.Context, tokenID, tenantID string) error
	RedeemAgentEnrollmentToken(ctx context.Context, tokenHash, hostUUID, agentID, fallbackLabel string) (*AgentEnrollmentToken, error)
	CreateComplianceException(ctx context.Context, e *ComplianceException) error
	ListComplianceExceptions(ctx context.Context) ([]ComplianceException, error)
	RevokeComplianceException(ctx context.Context, exceptionID string) error
	ListComplianceExceptionsTenant(ctx context.Context, tenantID string) ([]ComplianceException, error)
	GetComplianceException(ctx context.Context, tenantID, exceptionID string) (*ComplianceException, error)
	ApproveComplianceException(ctx context.Context, exceptionID, approver, tenantID string) error
	RejectComplianceException(ctx context.Context, exceptionID, approver, tenantID string) error
	RevokeComplianceExceptionTenant(ctx context.Context, exceptionID, tenantID string) error
	CreateTenant(ctx context.Context, t *Tenant) error
	ListTenants(ctx context.Context) ([]Tenant, error)
	GetTenant(ctx context.Context, tenantID string) (*Tenant, error)
	SetTenantStatus(ctx context.Context, tenantID, status string) (*Tenant, error)
	TenantBlocked(ctx context.Context, tenantID string) (bool, error)
	ExportTenantData(ctx context.Context, tenantID string) (*TenantDataExport, error)
	PurgeTenantData(ctx context.Context, tenantID string) (map[string]int64, error)
	GetAgentUpdatePolicy(ctx context.Context, tenantID string) (*AgentUpdatePolicy, error)
	UpsertAgentUpdatePolicy(ctx context.Context, tenantID string, p *AgentUpdatePolicy, updatedBy string) error
	SearchTenant(ctx context.Context, tenantID, query string, limit int) (*SearchResults, error)
	CapturePostureSnapshot(ctx context.Context, tenantID string) (*PostureSnapshot, error)
	ListPostureSnapshots(ctx context.Context, tenantID string, since time.Time, limit int) ([]PostureSnapshot, error)
	LLMTokenUsageSince(ctx context.Context, tenantID, createdBy string, since time.Time) (int64, error)
	LLMTokenUsageSplitSince(ctx context.Context, tenantID, createdBy string, since time.Time) (LLMTokenUsage, error)
	ListReportSchedules(ctx context.Context, tenantID string) ([]ReportSchedule, error)
	GetReportSchedule(ctx context.Context, tenantID, scheduleID string) (*ReportSchedule, error)
	CreateReportSchedule(ctx context.Context, s *ReportSchedule) (*ReportSchedule, error)
	UpdateReportSchedule(ctx context.Context, s *ReportSchedule) (*ReportSchedule, error)
	DeleteReportSchedule(ctx context.Context, tenantID, scheduleID string) (bool, error)
	ClaimDueReportSchedules(ctx context.Context, limit int) ([]ReportSchedule, error)
	RecordReportScheduleResult(ctx context.Context, tenantID, scheduleID, status, lastError string, ranAt time.Time) error
	ListFindingSavedViews(ctx context.Context, tenantID string) ([]FindingSavedView, error)
	UpsertFindingSavedView(ctx context.Context, v *FindingSavedView, updatedBy string) (*FindingSavedView, error)
	DeleteFindingSavedView(ctx context.Context, tenantID, viewID string) (bool, error)
	ListFindingBaselines(ctx context.Context, tenantID string) ([]FindingBaseline, error)
	UpsertFindingBaseline(ctx context.Context, b *FindingBaseline, createdBy string) (*FindingBaseline, error)
	RevokeFindingBaseline(ctx context.Context, tenantID, baselineID, revokedBy string) (*FindingBaseline, error)
	ScanDiff(ctx context.Context, tenantID, hostUUID, fromScanID, toScanID string) (*ScanDiff, error)
	CreateExportJob(ctx context.Context, tenantID, format, requestedBy string) (*ExportJob, error)
	GetExportJob(ctx context.Context, tenantID, jobID string) (*ExportJob, error)
	ListExportJobs(ctx context.Context, tenantID string, limit int) ([]ExportJob, error)
	ClaimNextExportJob(ctx context.Context) (*ExportJob, error)
	CompleteExportJob(ctx context.Context, jobID string, body []byte, filename, contentType string) error
	FailExportJob(ctx context.Context, jobID, errMsg string) error
	PruneExpiredExportJobs(ctx context.Context) error
	CreateLLMBatch(ctx context.Context, batch *LLMBatch, items []LLMBatchItem) error
	GetLLMBatch(ctx context.Context, tenantID, batchID string) (*LLMBatch, error)
	ListLLMBatches(ctx context.Context, tenantID string, limit int) ([]LLMBatch, error)
	CancelLLMBatch(ctx context.Context, tenantID, batchID string) (*LLMBatch, error)
	RetryFailedLLMBatchItems(ctx context.Context, tenantID, batchID string) (*LLMBatch, error)
	ClaimNextLLMBatchItem(ctx context.Context) (*LLMBatchItem, error)
	CompleteLLMBatchItem(ctx context.Context, batchID, findingID, status, errMsg string) error
	PruneExpiredLLMBatches(ctx context.Context) error
	GetAssetMetadata(ctx context.Context, hostUUID string) (*AssetMetadata, error)
	UpsertAssetMetadata(ctx context.Context, m *AssetMetadata, updatedBy string) error
	DeleteAssetMetadata(ctx context.Context, hostUUID, deletedBy string) (bool, error)
	ListAssetMetadataForTenant(ctx context.Context, tenantID string) ([]AssetMetadata, error)
	ListAssetMetadataHistory(ctx context.Context, hostUUID string) ([]AssetMetadataHistory, error)
	AssetDepartmentCounts(ctx context.Context, tenantID string) ([]DepartmentAssetCount, error)
	ListRegistryAssetsForTenant(ctx context.Context, tenantID string) ([]AssetRegistryEntry, error)
	GetAgentDiagnostics(ctx context.Context, hostUUID string) (string, error)
	UpdateAgentDiagnostics(ctx context.Context, hostUUID, logs string) error
	GetWebhooks(ctx context.Context, tenantID string) ([]Webhook, error)
	GetWebhookByID(ctx context.Context, webhookID string) (*Webhook, error)
	InsertWebhook(ctx context.Context, wh *Webhook) error
	DeleteWebhook(ctx context.Context, webhookID, tenantID string) error
	InsertWebhookDelivery(ctx context.Context, d *WebhookDelivery) error
	GetWebhookDelivery(ctx context.Context, tenantID, deliveryID string) (*WebhookDelivery, error)
	ListWebhookDeliveries(ctx context.Context, tenantID, status, webhookID string, limit int, cursor *DeliveryCursor) ([]WebhookDelivery, int64, error)
	ClaimDueWebhookDeliveries(ctx context.Context, limit int) ([]WebhookDelivery, error)
	RecordWebhookDeliveryResult(ctx context.Context, deliveryID, status string, httpStatus int, errMsg string, nextAttemptAt *time.Time) error
	RetryWebhookDelivery(ctx context.Context, tenantID, deliveryID string) (*WebhookDelivery, error)
	PruneWebhookDeliveries(ctx context.Context, before time.Time) error
	ListNotificationRoutes(ctx context.Context, tenantID string) ([]NotificationRoute, error)
	GetNotificationRoute(ctx context.Context, tenantID, routeID string) (*NotificationRoute, error)
	InsertNotificationRoute(ctx context.Context, route *NotificationRoute) error
	UpdateNotificationRoute(ctx context.Context, route *NotificationRoute) error
	DeleteNotificationRoute(ctx context.Context, tenantID, routeID string) error
	InsertNotificationDelivery(ctx context.Context, d *NotificationDelivery) error
	RecordNotificationDeliveryAttempt(ctx context.Context, deliveryID, status, lastError string, nextAttemptAt *time.Time, delivered bool) error
	RecentNotificationDelivery(ctx context.Context, routeID, findingID string, since time.Time) (bool, error)
	ListNotificationDeliveries(ctx context.Context, tenantID, routeID string, limit int, cursor *DeliveryCursor) ([]NotificationDelivery, int64, error)
	ListDueNotificationDeliveries(ctx context.Context, limit int) ([]NotificationDelivery, error)
	GetRetentionPolicy(ctx context.Context) (*RetentionPolicy, error)
	UpdateRetentionPolicy(ctx context.Context, rp *RetentionPolicy) error
	PurgeOldTelemetry(ctx context.Context, days int) (int64, error)
	GetConfigProfiles(ctx context.Context) ([]ConfigProfile, error)
	CreateConfigProfile(ctx context.Context, cp *ConfigProfile) error
	DeleteConfigProfile(ctx context.Context, profileID string) error
	GetAgentProfileMappings(ctx context.Context) ([]AgentProfileMapping, error)
	MapAgentToProfile(ctx context.Context, hostUUID, profileID string) error
	GetConfigForAgent(ctx context.Context, hostUUID string) (*FleetConfig, error)
	CreateAnalysisJob(ctx context.Context, job *LLMAnalysisJob) error
	GetAnalysisJob(ctx context.Context, jobID string) (*LLMAnalysisJob, error)
	UpdateAnalysisJob(ctx context.Context, job *LLMAnalysisJob) error
	ListAnalysisJobs(ctx context.Context, params QueryParams) ([]LLMAnalysisJob, int64, error)
	CreateVerdict(ctx context.Context, verdict *LLMVerdict) error
	GetVerdictByFinding(ctx context.Context, findingID string) (*LLMVerdict, error)
	GetVerdictByID(ctx context.Context, verdictID string) (*LLMVerdict, error)
	GetVerdictByJob(ctx context.Context, jobID string) (*LLMVerdict, error)
	SetVerdictReview(ctx context.Context, verdictID, decision, reviewedBy, note string) (*LLMVerdict, error)
	GetLLMUsage(ctx context.Context) (*LLMUsage, error)
	RecordProvenance(ctx context.Context, prov *LLMProvenance) error
	ListProvenance(ctx context.Context, findingID string) ([]LLMProvenance, error)
	CreateSuggestion(ctx context.Context, s *LLMSuggestion) error
	GetSuggestionByJob(ctx context.Context, jobID string) (*LLMSuggestion, error)
	GetSuggestionByFinding(ctx context.Context, findingID string) (*LLMSuggestion, error)
	GetSuggestionByID(ctx context.Context, suggestionID string) (*LLMSuggestion, error)
	SetSuggestionReview(ctx context.Context, suggestionID, decision, reviewedBy, note string) (*LLMSuggestion, error)
	UpsertAgilityMetrics(ctx context.Context, metrics *AgilityMetrics) error
	GetAgilityMetrics(ctx context.Context, hostUUID string) (*AgilityMetrics, error)
	GetFleetAgilityMetrics(ctx context.Context) ([]AgilityMetrics, error)
	CreateWavePlan(ctx context.Context, plan *WavePlan) error
	GetWavePlans(ctx context.Context, tenantID string) ([]WavePlan, error)
	UpdateWavePlan(ctx context.Context, plan *WavePlan) error
	DeleteWavePlan(ctx context.Context, planID string) error
	RecordLifecycleEvent(ctx context.Context, evt *FindingLifecycleEvent) error
	ListLifecycleEvents(ctx context.Context, findingID string) ([]FindingLifecycleEvent, error)
	TenantLifecycleEvents(ctx context.Context, tenantID string, since time.Time) ([]FindingLifecycleEvent, error)
	AddFindingComment(ctx context.Context, c *FindingComment) error
	ListFindingComments(ctx context.Context, findingID string) ([]FindingComment, error)
	UpsertFindingAssignment(ctx context.Context, a *FindingAssignment) error
	ListFindingAssignments(ctx context.Context) ([]FindingAssignment, error)
	GetFindingAssignment(ctx context.Context, findingID string) (*FindingAssignment, error)
	GetCertHealth(ctx context.Context) (*CertHealth, error)
	GetCertHealthForTenant(ctx context.Context, tenantID string) (*CertHealth, error)
	ListCertificatesForTenant(ctx context.Context, tenantID string) ([]TLSCertificate, error)
	ListExpiringCertificates(ctx context.Context, withinDays int) ([]TenantCertificate, error)
	FindingsByHost(ctx context.Context, hostUUID string) ([]Finding, error)
}

type CertHealth struct {
	Expired      int `json:"expired"`
	Expiring30   int `json:"expiring_30_days"`
	Expiring90   int `json:"expiring_90_days"`
	TotalTracked int `json:"total_tracked"`
}

var (
	// ErrNotEnoughScans means a scan diff was requested for a host with fewer
	// than two recorded scans and no explicit scan ids.
	ErrNotEnoughScans = errors.New("at least two scans are required")
	// ErrScanNotFound means a requested scan does not belong to the host/tenant.
	ErrScanNotFound = errors.New("scan not found")
)

// PostureSnapshot is one tenant posture/risk point-in-time snapshot used for
// trend charts and delta reporting.
type PostureSnapshot struct {
	SnapshotID         int64            `json:"snapshot_id"`
	TenantID           string           `json:"tenant_id,omitempty"`
	CapturedAt         time.Time        `json:"captured_at"`
	Assets             int64            `json:"assets"`
	Components         int64            `json:"components"`
	Findings           int64            `json:"findings"`
	CriticalFindings   int64            `json:"critical_findings"`
	HighFindings       int64            `json:"high_findings"`
	MediumFindings     int64            `json:"medium_findings"`
	LowFindings        int64            `json:"low_findings"`
	OpenMigrations     int64            `json:"open_migrations"`
	StalledAgents      int64            `json:"stalled_agents"`
	ReadinessScore     int              `json:"readiness_score"`
	ReadinessBreakdown map[string]int   `json:"readiness_breakdown,omitempty"`
	AlgorithmHistogram map[string]int64 `json:"algorithm_histogram,omitempty"`
}

// PostureDelta is the change between the first and last snapshot in a trend.
type PostureDelta struct {
	Assets           int64 `json:"assets"`
	Components       int64 `json:"components"`
	Findings         int64 `json:"findings"`
	CriticalFindings int64 `json:"critical_findings"`
	HighFindings     int64 `json:"high_findings"`
	MediumFindings   int64 `json:"medium_findings"`
	LowFindings      int64 `json:"low_findings"`
	OpenMigrations   int64 `json:"open_migrations"`
	StalledAgents    int64 `json:"stalled_agents"`
	ReadinessScore   int   `json:"readiness_score"`
}

// ScanComponentSummary is a component entry in a scan-to-scan diff.
type ScanComponentSummary struct {
	BomRef        string          `json:"bom_ref"`
	Name          string          `json:"name"`
	Version       string          `json:"version"`
	ComponentType string          `json:"component_type,omitempty"`
	FilePath      string          `json:"file_path,omitempty"`
	Language      string          `json:"language,omitempty"`
	Algorithms    json.RawMessage `json:"algorithms,omitempty"`
	Dependencies  json.RawMessage `json:"dependencies,omitempty"`
	Reachable     bool            `json:"reachable"`
}

// ScanComponentChange is a component present in both scans with changed
// version/algorithms/dependencies/reachability/metadata.
type ScanComponentChange struct {
	Key      string                `json:"key"`
	Name     string                `json:"name"`
	FilePath string                `json:"file_path,omitempty"`
	From     *ScanComponentSummary `json:"from,omitempty"`
	To       *ScanComponentSummary `json:"to,omitempty"`
}

// ScanComponentDiff groups component changes between two scans.
type ScanComponentDiff struct {
	New       []ScanComponentSummary `json:"new"`
	Removed   []ScanComponentSummary `json:"removed"`
	Changed   []ScanComponentChange  `json:"changed"`
	Unchanged int                    `json:"unchanged"`
}

// ScanFindingSummary is a finding occurrence entry in a scan diff.
type ScanFindingSummary struct {
	FindingID        string  `json:"finding_id"`
	Severity         int32   `json:"severity"`
	Title            string  `json:"title"`
	Description      string  `json:"description"`
	AssetRef         string  `json:"asset_ref"`
	Algorithm        string  `json:"algorithm"`
	PolicyRuleID     string  `json:"policy_rule_id"`
	MigrationProfile string  `json:"migration_profile"`
	Confidence       float64 `json:"confidence"`
}

// ScanFindingChange is a persisting finding whose severity increased.
type ScanFindingChange struct {
	Key  string              `json:"key"`
	From *ScanFindingSummary `json:"from,omitempty"`
	To   *ScanFindingSummary `json:"to,omitempty"`
}

// ScanFindingDiff groups finding changes between two scans.
type ScanFindingDiff struct {
	New        []ScanFindingSummary `json:"new"`
	Resolved   []ScanFindingSummary `json:"resolved"`
	Regressed  []ScanFindingChange  `json:"regressed"`
	Persisting int                  `json:"persisting"`
}

// ExportJob is a tenant-scoped asynchronous export request and its generated
// downloadable artifact. Body is omitted from JSON metadata responses.
// LLMBatch is a durable tenant-scoped batch of LLM analysis jobs. Summary
// counts (total/queued/running/completed/failed/cancelled) are computed from
// llm_batch_items on read so replicas cannot drift out of sync.
type LLMBatch struct {
	BatchID         string            `json:"batch_id"`
	TenantID        string            `json:"tenant_id,omitempty"`
	CreatedBy       string            `json:"created_by"`
	JobType         string            `json:"job_type,omitempty"`
	Skipped         int               `json:"skipped"`
	CancelRequested bool              `json:"cancel_requested"`
	Status          string            `json:"status,omitempty"`
	Total           int               `json:"total"`
	Queued          int               `json:"queued"`
	Running         int               `json:"running"`
	Completed       int               `json:"completed"`
	Failed          int               `json:"failed"`
	Cancelled       int               `json:"cancelled"`
	CreatedAt       time.Time         `json:"created_at"`
	UpdatedAt       time.Time         `json:"updated_at"`
	CancelledAt     *time.Time        `json:"cancelled_at,omitempty"`
	ExpiresAt       *time.Time        `json:"expires_at,omitempty"`
	Jobs            map[string]string `json:"jobs,omitempty"`
	Errors          map[string]string `json:"errors,omitempty"`
}

// LLMBatchItem is one queued finding job within an LLM batch. TenantID and
// JobType are joined from the parent batch when claimed by the worker.
type LLMBatchItem struct {
	BatchID   string `json:"batch_id"`
	TenantID  string `json:"tenant_id,omitempty"`
	FindingID string `json:"finding_id"`
	JobID     string `json:"job_id"`
	JobType   string `json:"job_type,omitempty"`
	Status    string `json:"status"`
	Attempts  int    `json:"attempts"`
	Error     string `json:"error,omitempty"`
}

// ReportSchedule is a tenant-scoped scheduled report delivered to a webhook
// with HMAC signing. SecretToken is never serialized; HasSecret reports whether
// one is stored.
type ReportSchedule struct {
	ScheduleID      string     `json:"schedule_id"`
	TenantID        string     `json:"tenant_id,omitempty"`
	Name            string     `json:"name"`
	Format          string     `json:"format"`
	IntervalHours   int        `json:"interval_hours"`
	DeliveryChannel string     `json:"delivery_channel"`
	WebhookURL      string     `json:"webhook_url"`
	RouteID         string     `json:"route_id,omitempty"`
	EmailTo         string     `json:"email_to,omitempty"`
	SecretToken     string     `json:"-"`
	HasSecret       bool       `json:"has_secret"`
	Enabled         bool       `json:"enabled"`
	NextRunAt       time.Time  `json:"next_run_at"`
	LastRunAt       *time.Time `json:"last_run_at,omitempty"`
	LastStatus      string     `json:"last_status,omitempty"`
	LastError       string     `json:"last_error,omitempty"`
	CreatedBy       string     `json:"created_by,omitempty"`
	CreatedAt       time.Time  `json:"created_at"`
	UpdatedAt       time.Time  `json:"updated_at"`
}

// FindingSavedView is a tenant-shared saved findings filter/sort view.
type FindingSavedView struct {
	ViewID        string    `json:"view_id"`
	TenantID      string    `json:"tenant_id,omitempty"`
	Name          string    `json:"name"`
	Search        string    `json:"search"`
	SlaOnly       bool      `json:"sla_only"`
	MinConfidence float64   `json:"min_confidence"`
	SortCol       string    `json:"sort_col"`
	SortDir       string    `json:"sort_dir"`
	UpdatedBy     string    `json:"updated_by,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

type ExportJob struct {
	JobID       string     `json:"job_id"`
	TenantID    string     `json:"tenant_id,omitempty"`
	Format      string     `json:"format"`
	RequestedBy string     `json:"requested_by,omitempty"`
	Status      string     `json:"status"`
	Filename    string     `json:"filename,omitempty"`
	ContentType string     `json:"content_type,omitempty"`
	Size        int        `json:"size,omitempty"`
	Error       string     `json:"error,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	StartedAt   *time.Time `json:"started_at,omitempty"`
	CompletedAt *time.Time `json:"completed_at,omitempty"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	Body        []byte     `json:"-"`
}

// ScanDiff is a tenant-scoped scan-to-scan comparison for one host.
type ScanDiff struct {
	HostUUID   string            `json:"host_uuid"`
	Hostname   string            `json:"hostname,omitempty"`
	FromScan   ScanRun           `json:"from_scan"`
	ToScan     ScanRun           `json:"to_scan"`
	Components ScanComponentDiff `json:"components"`
	Findings   ScanFindingDiff   `json:"findings"`
}

// TLSCertificate is one discovered TLS certificate for tenant inventory views.
// State is computed at read time: expired | expiring_30d | expiring_90d | valid | unknown.
type TLSCertificate struct {
	CertID          string     `json:"cert_id"`
	HostUUID        string     `json:"host_uuid"`
	Hostname        string     `json:"hostname,omitempty"`
	Target          string     `json:"target"`
	ProtocolVersion string     `json:"protocol_version,omitempty"`
	CipherSuite     string     `json:"cipher_suite,omitempty"`
	Subject         string     `json:"subject"`
	Issuer          string     `json:"issuer"`
	NotAfter        *time.Time `json:"not_after,omitempty"`
	LastSeenAt      time.Time  `json:"last_seen_at"`
	ScanID          string     `json:"scan_id,omitempty"`
	State           string     `json:"state"`
	DaysUntilExpiry *int       `json:"days_until_expiry,omitempty"`
}

// TenantCertificate pairs a certificate with its owning tenant for alert scans.
type TenantCertificate struct {
	TenantID    string
	Certificate TLSCertificate
}

// ComputeCertificateExpiry derives the certificate expiry state and an
// approximate whole-days-until-expiry value (negative when already expired).
func ComputeCertificateExpiry(notAfter *time.Time, now time.Time) (string, *int) {
	if notAfter == nil {
		return "unknown", nil
	}
	days := int(math.Ceil(notAfter.Sub(now).Hours() / 24))
	switch {
	case notAfter.Before(now):
		return "expired", &days
	case notAfter.Before(now.Add(30 * 24 * time.Hour)):
		return "expiring_30d", &days
	case notAfter.Before(now.Add(90 * 24 * time.Hour)):
		return "expiring_90d", &days
	default:
		return "valid", &days
	}
}

type Postgres struct {
	pool         *pgxpool.Pool
	stallSeconds int
	databaseURL  string
}

// TenantMetric is a per-tenant posture/configuration snapshot rendered as
// labeled Prometheus gauges by /metrics.
type TenantMetric struct {
	TenantID           string
	Assets             int64
	OpenFindings       int64
	CriticalOpen       int64
	HighOpen           int64
	NotificationRoutes int64
}

// QueueMetric is one queue/state depth sample (agent commands, migration
// commands, LLM jobs, notification deliveries).
type QueueMetric struct {
	Queue string
	State string
	Count int64
}

// OperationalMetrics aggregates scrape-time metrics not derivable from
// in-process counters: per-tenant posture, queue depths, ingest lag and large
// table estimates.
// CrisisTenantMetrics holds per-tenant crisis-response operational metrics.
type CrisisTenantMetrics struct {
	TenantID                         string
	PlansByStatus                    map[string]int64
	ActionsByStatus                  map[string]int64
	ContainmentActive                int64
	AutoActionsPendingCommand        int64
	CriticalBusinessServicesAffected int64
	PendingLinkedCases               int64
	OldestOpenPlanAgeSeconds         int64
	SLABreachedActions               int64
}

type OperationalMetrics struct {
	Tenants                []TenantMetric
	Queues                 []QueueMetric
	IngestLagSeconds       float64
	ProgressEventsEstimate int64
}

type Overview struct {
	Assets             int64             `json:"assets"`
	Components         int64             `json:"components"`
	Findings           int64             `json:"findings"`
	CriticalFindings   int64             `json:"critical_findings"`
	HighFindings       int64             `json:"high_findings"`
	MediumFindings     int64             `json:"medium_findings"`
	LowFindings        int64             `json:"low_findings"`
	OpenMigrations     int64             `json:"open_migrations"`
	StalledAgents      int64             `json:"stalled_agents"`
	ReadinessScore     int               `json:"readiness_score"`
	ReadinessFormula   string            `json:"readiness_formula,omitempty"`
	ReadinessConfig    *readiness.Config `json:"readiness_config,omitempty"`
	ReadinessBreakdown map[string]int    `json:"readiness_breakdown"`
	AlgorithmHistogram map[string]int64  `json:"algorithm_histogram"`
}

type Asset struct {
	HostUUID          string     `json:"host_uuid"`
	Hostname          string     `json:"hostname"`
	OSName            string     `json:"os_name"`
	OSVersion         string     `json:"os_version"`
	Arch              string     `json:"arch"`
	ExecutionMode     int32      `json:"execution_mode"`
	LastSeen          time.Time  `json:"last_seen"`
	ScanProgress      int        `json:"scan_progress"`
	CurrentScanPath   string     `json:"current_scan_path"`
	CPUUsage          float64    `json:"cpu_usage"`
	MemUsage          float64    `json:"mem_usage"`
	Status            string     `json:"status"`
	TotalFilesScanned int        `json:"total_files_scanned"`
	FilesSkipped      int        `json:"files_skipped"` // OPS-007: unchanged files skipped last scan
	AgentVersion      string     `json:"agent_version"`
	ObservedIP        string     `json:"observed_ip"`
	DNSName           string     `json:"dns_name"`
	FirstRegisteredAt time.Time  `json:"first_registered_at"`
	LastRegisteredAt  time.Time  `json:"last_registered_at"`
	LastScanID        string     `json:"last_scan_id"`
	LastScanFinished  *time.Time `json:"last_scan_finished,omitempty"`
	LastScanSeverity  int        `json:"last_scan_severity"`
	OpenFindings      int        `json:"open_findings"`
}

type AgentHeartbeat struct {
	HostUUID          string  `json:"host_uuid"`
	ScanProgress      int     `json:"scan_progress"`
	CurrentScanPath   string  `json:"current_scan_path"`
	CPUUsage          float64 `json:"cpu_usage"`
	MemUsage          float64 `json:"mem_usage"`
	Status            string  `json:"status"`
	TotalFilesScanned int     `json:"total_files_scanned"`
	FilesSkipped      int     `json:"files_skipped"` // OPS-007
	MetricsPresent    *bool   `json:"metrics_present,omitempty"`
}

type Finding struct {
	FindingID        string     `json:"finding_id"`
	HostUUID         string     `json:"host_uuid"`
	Severity         int32      `json:"severity"`
	Title            string     `json:"title"`
	Description      string     `json:"description"`
	AssetRef         string     `json:"asset_ref"`
	Algorithm        string     `json:"algorithm"`
	PolicyRuleID     string     `json:"policy_rule_id"`
	MigrationProfile string     `json:"migration_profile"`
	Status           string     `json:"status"` // open | accepted_risk | false_positive | remediated
	UpdatedBy        string     `json:"updated_by"`
	UpdatedAt        time.Time  `json:"updated_at"`
	CreatedAt        time.Time  `json:"created_at"`
	Confidence       float64    `json:"confidence"`
	TelemetryID      string     `json:"telemetry_id"`
	Hostname         string     `json:"hostname"`
	AgentVersion     string     `json:"agent_version"`
	ScanFinished     *time.Time `json:"scan_finished,omitempty"`
}

// FindingCursor is the keyset position for the default findings ordering
// (severity DESC, finding_id ASC).
type FindingCursor struct {
	Severity  int32
	FindingID string
}

// ComponentCursor is the keyset position for the default component ordering
// (scan_finished DESC, host_uuid ASC, bom_ref ASC, scan_id ASC).
type ComponentCursor struct {
	ScanFinished time.Time
	HostUUID     string
	BomRef       string
	ScanID       string
}

// QueryParams is used for paginated, filtered, sorted queries.
type QueryParams struct {
	Limit     int
	Offset    int
	Sort      string // column name
	Order     string // asc | desc
	Search    string // keyword filter
	HostUUID  string
	ScanID    string
	Algorithm string
	AssetRef  string
	Status    string
	// SeverityGte/SeverityLte/MinConfidence filter findings (0 = no filter).
	SeverityGte      int
	SeverityLte      int
	MinConfidence    float64
	IncludeBaselined bool
	// SlaBreached restricts findings to open assignments past their due date.
	SlaBreached bool
	DateFrom    *time.Time
	DateTo      *time.Time
	// TenantID, when non-empty, restricts results to the tenant's assets (WP-020). Only
	// honored by queries that join assets (findings); empty = no tenant filter.
	TenantID string
	// DepartmentIDs, when non-empty, restricts results to assets whose metadata
	// department is in the set (department-scoped permission groups).
	DepartmentIDs   []string
	CursorFinding   *FindingCursor
	CursorComponent *ComponentCursor
}

type FleetQueryParams struct {
	QueryParams
	Status   string
	OSName   string
	Severity int
	DateFrom *time.Time
	DateTo   *time.Time
	// CursorLastSeen/CursorHostUUID implement keyset pagination for the default
	// last_seen DESC, host_uuid ASC asset ordering.
	CursorLastSeen *time.Time
	CursorHostUUID string
	// TenantID, when non-empty, restricts results to assets in that tenant (WP-020
	// row-level scoping). Empty means no tenant filter (callers that don't scope).
	TenantID string
}

type ScanQueryParams struct {
	QueryParams
	HostUUID string
	Severity int
	DateFrom *time.Time
	DateTo   *time.Time
}

type ScanRun struct {
	ScanID                  string    `json:"scan_id"`
	HostUUID                string    `json:"host_uuid"`
	Hostname                string    `json:"hostname"`
	AgentVersion            string    `json:"agent_version"`
	OSName                  string    `json:"os_name"`
	OSVersion               string    `json:"os_version"`
	ObservedIP              string    `json:"observed_ip"`
	ScanStarted             time.Time `json:"scan_started"`
	ScanFinished            time.Time `json:"scan_finished"`
	ReceivedAt              time.Time `json:"received_at"`
	Status                  string    `json:"status"`
	ComponentCount          int       `json:"component_count"`
	FindingCount            int       `json:"finding_count"`
	CriticalCount           int       `json:"critical_count"`
	HighCount               int       `json:"high_count"`
	MaxSeverity             int       `json:"max_severity"`
	NetworkObservationCount int       `json:"network_observation_count"`
}

type ConnectionSession struct {
	SessionID      string     `json:"session_id"`
	HostUUID       string     `json:"host_uuid"`
	ConnectedAt    time.Time  `json:"connected_at"`
	DisconnectedAt *time.Time `json:"disconnected_at,omitempty"`
	LastSeen       time.Time  `json:"last_seen"`
	ObservedIP     string     `json:"observed_ip"`
	AgentVersion   string     `json:"agent_version"`
	Status         string     `json:"status"`
}

type AgentCommand struct {
	CommandID   string     `json:"command_id"`
	HostUUID    string     `json:"host_uuid"`
	Command     string     `json:"command"`
	Status      string     `json:"status"`
	QueuedAt    time.Time  `json:"queued_at"`
	DeliveredAt *time.Time `json:"delivered_at,omitempty"`
	CompletedAt *time.Time `json:"completed_at,omitempty"`
	Output      string     `json:"output,omitempty"`
}

// AgentRemotePlugin is a signed plugin manifest pushed to agents through
// /api/agent/config. Agents verify the SHA-256 and HMAC-SHA256 signature over
// ManifestTOML with their command signing key before loading plugin commands.
type AgentRemotePlugin struct {
	Name         string `json:"name"`
	Version      string `json:"version"`
	ManifestTOML string `json:"manifest_toml"`
	SHA256       string `json:"sha256"`
	Signature    string `json:"signature"`
}

type AgentScanConfig struct {
	HostUUID                    string                `json:"host_uuid"`
	Configured                  bool                  `json:"configured"`
	Version                     int64                 `json:"version"`
	AppliedVersion              int64                 `json:"applied_version"`
	AppliedAt                   *time.Time            `json:"applied_at,omitempty"`
	LastError                   string                `json:"last_error,omitempty"`
	UpdatedAt                   *time.Time            `json:"updated_at,omitempty"`
	UpdatedBy                   string                `json:"updated_by,omitempty"`
	PolicyVersion               string                `json:"policy_version"`
	DeniedAlgorithms            []string              `json:"denied_algorithms,omitempty"`
	Quarantined                 bool                  `json:"quarantined"`
	QuarantineReason            string                `json:"quarantine_reason,omitempty"`
	TrafficPolicyVersion        string                `json:"traffic_policy_version"`
	TrafficBlocks               []crisis.TrafficBlock `json:"traffic_blocks,omitempty"`
	PluginRegistryVersion       string                `json:"plugin_registry_version,omitempty"`
	Plugins                     []AgentRemotePlugin   `json:"plugins,omitempty"`
	ScanRoots                   []string              `json:"scan_roots"`
	ExcludeDirs                 []string              `json:"exclude_dirs"`
	IncludeExtensions           []string              `json:"include_extensions"`
	ScanIntervalSeconds         uint64                `json:"scan_interval_seconds"`
	MaxFileBytes                uint64                `json:"max_file_bytes"`
	MaxBinaryBytes              uint64                `json:"max_binary_bytes"`
	NetworkTargets              []string              `json:"network_targets"`
	EnableBinaryAnalysis        bool                  `json:"enable_binary_analysis"`
	EnableRuntimeDiscovery      bool                  `json:"enable_runtime_discovery"`
	EnableProcessMemoryScraping bool                  `json:"enable_process_memory_scraping"`
	EnablePluginDiscovery       bool                  `json:"enable_plugin_discovery"`
	EnableActiveTLSProbing      bool                  `json:"enable_active_tls_probing"`
}

type Component struct {
	HostUUID       string    `json:"host_uuid"`
	TelemetryID    string    `json:"telemetry_id"`
	BomRef         string    `json:"bom_ref"`
	Name           string    `json:"name"`
	Version        string    `json:"version"`
	ComponentType  string    `json:"component_type"`
	FilePath       string    `json:"file_path"`
	Language       string    `json:"language"`
	Algorithms     []string  `json:"algorithms"`
	Dependencies   []string  `json:"dependencies"`
	Reachable      bool      `json:"reachable"`
	ScanFinishedAt int64     `json:"scan_finished_unix"`
	ScanFinished   time.Time `json:"-"`
}

type Migration struct {
	CommandID        string                 `json:"command_id"`
	HostUUID         string                 `json:"host_uuid"`
	TargetService    string                 `json:"target_service"`
	MigrationProfile string                 `json:"migration_profile"`
	TargetKEM        string                 `json:"target_kem"`
	TargetSignature  string                 `json:"target_signature"`
	ConfigPath       string                 `json:"config_path"`
	State            int32                  `json:"state"`
	DryRun           bool                   `json:"dry_run"`
	IssuedAt         time.Time              `json:"issued_at"`
	UpdatedAt        time.Time              `json:"updated_at"`
	LastError        string                 `json:"last_error"`
	Output           string                 `json:"output"`
	ObservedTLS      *pb.NetworkObservation `json:"observed_tls,omitempty"`
	ChangeTicket     string                 `json:"change_ticket,omitempty"`
}

type Webhook struct {
	WebhookID   string    `json:"webhook_id"`
	TenantID    string    `json:"tenant_id,omitempty"`
	URL         string    `json:"url"`
	SecretToken string    `json:"secret_token"`
	Active      bool      `json:"active"`
	CreatedAt   time.Time `json:"created_at"`
}

// WebhookDelivery is one durable signed webhook attempt for a tenant webhook.
// Status flows pending -> delivering -> delivered, or retrying with exponential
// backoff, eventually dlq after max attempts (operator redrive resets it).
// DeliveryCursor is the keyset position for delivery lists ordered by
// created_at DESC, delivery_id DESC.
type DeliveryCursor struct {
	CreatedAt  time.Time
	DeliveryID string
}

type WebhookDelivery struct {
	DeliveryID     string          `json:"delivery_id"`
	WebhookID      string          `json:"webhook_id"`
	TenantID       string          `json:"tenant_id,omitempty"`
	EventType      string          `json:"event_type"`
	EventID        string          `json:"event_id,omitempty"`
	Payload        json.RawMessage `json:"payload,omitempty"`
	Status         string          `json:"status"`
	Attempts       int             `json:"attempts"`
	LastHTTPStatus int             `json:"last_http_status,omitempty"`
	LastError      string          `json:"last_error,omitempty"`
	NextAttemptAt  *time.Time      `json:"next_attempt_at,omitempty"`
	DeliveredAt    *time.Time      `json:"delivered_at,omitempty"`
	CreatedAt      time.Time       `json:"created_at"`
	UpdatedAt      time.Time       `json:"updated_at"`
}

// NotificationRoute is an operator-configured, tenant-scoped alert delivery
// target (Slack, Teams, generic webhook, email, PagerDuty or Opsgenie) with
// severity gating, dedup window and optional quiet hours. Secrets (URL tokens,
// routing keys, SMTP password, webhook signing secret) are stored in Target /
// Config and masked by the HTTP API on reads.
type NotificationRoute struct {
	RouteID      string            `json:"route_id"`
	TenantID     string            `json:"tenant_id"`
	Name         string            `json:"name"`
	Channel      string            `json:"channel"`
	Target       string            `json:"target"`
	Config       map[string]string `json:"config,omitempty"`
	MinSeverity  int               `json:"min_severity"`
	DedupMinutes int               `json:"dedup_minutes"`
	QuietStart   string            `json:"quiet_start,omitempty"`
	QuietEnd     string            `json:"quiet_end,omitempty"`
	Enabled      bool              `json:"enabled"`
	CreatedBy    string            `json:"created_by,omitempty"`
	CreatedAt    time.Time         `json:"created_at"`
	UpdatedAt    time.Time         `json:"updated_at,omitempty"`
}

// NotificationDelivery records one attempted (or queued/deduplicated) alert
// delivery so failures can be retried with backoff/jitter and inspected in the
// dashboard. Payload holds the serialized alert for retry/test purposes and is
// not serialized to clients.
type NotificationDelivery struct {
	DeliveryID    string     `json:"delivery_id"`
	RouteID       string     `json:"route_id"`
	TenantID      string     `json:"tenant_id"`
	FindingID     string     `json:"finding_id"`
	HostUUID      string     `json:"host_uuid,omitempty"`
	Channel       string     `json:"channel"`
	Severity      int        `json:"severity"`
	Subject       string     `json:"subject"`
	Status        string     `json:"status"`
	Attempts      int        `json:"attempts"`
	LastError     string     `json:"last_error,omitempty"`
	NextAttemptAt *time.Time `json:"next_attempt_at,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
	DeliveredAt   *time.Time `json:"delivered_at,omitempty"`
	Payload       []byte     `json:"-"`
}

type RetentionPolicy struct {
	PolicyKey     string    `json:"policy_key"`
	TenantID      string    `json:"tenant_id,omitempty"`
	RetentionDays int       `json:"retention_days"`
	AutoPurge     bool      `json:"auto_purge"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// PostgresConfig holds database connection and pool settings.
type PostgresConfig struct {
	DatabaseURL        string
	MaxConns           int
	MinConns           int
	MaxConnLifetime    time.Duration
	MaxConnIdleTime    time.Duration
	StatementTimeoutMs int
	StallSeconds       int
}

type LLMAnalysisJob struct {
	JobID       string     `json:"job_id"`
	FindingID   string     `json:"finding_id"`
	JobType     string     `json:"job_type"`
	Status      string     `json:"status"`
	ErrorMsg    string     `json:"error,omitempty"`
	CreatedBy   string     `json:"created_by"`
	CreatedAt   time.Time  `json:"created_at"`
	StartedAt   *time.Time `json:"started_at,omitempty"`
	CompletedAt *time.Time `json:"completed_at,omitempty"`
}

type LLMVerdict struct {
	VerdictID         string    `json:"verdict_id"`
	JobID             string    `json:"job_id"`
	FindingID         string    `json:"finding_id"`
	Verdict           string    `json:"verdict"`
	AdjustedSeverity  *int      `json:"adjusted_severity,omitempty"`
	Confidence        float64   `json:"confidence"`
	Reasoning         string    `json:"reasoning"`
	EvidenceCitations []string  `json:"evidence_citations"`
	AbstentionReason  string    `json:"abstention_reason,omitempty"`
	Model             string    `json:"model"`
	PromptVersion     string    `json:"prompt_version"`
	CreatedAt         time.Time `json:"created_at"`
	// Human review of the verdict (LLM-022). Recording a decision does not itself
	// change finding state — authority stays with the deterministic engine + operator.
	ReviewDecision string     `json:"review_decision,omitempty"` // "" | "approved" | "rejected"
	ReviewedBy     string     `json:"reviewed_by,omitempty"`
	ReviewedAt     *time.Time `json:"reviewed_at,omitempty"`
	ReviewNote     string     `json:"review_note,omitempty"`
}

type LLMProvenance struct {
	ProvenanceID  string    `json:"provenance_id"`
	JobID         string    `json:"job_id"`
	FindingID     string    `json:"finding_id"`
	Provider      string    `json:"provider"`
	Model         string    `json:"model"`
	PromptName    string    `json:"prompt_name"`
	PromptVersion string    `json:"prompt_version"`
	InputHash     string    `json:"input_hash"`
	OutputHash    string    `json:"output_hash"`
	TokensIn      int       `json:"tokens_input"`
	TokensOut     int       `json:"tokens_output"`
	LatencyMS     int       `json:"latency_ms"`
	CreatedAt     time.Time `json:"created_at"`
}

// LLMSuggestion is a persisted remediation suggestion (LLM-011). human_approval_required
// is always true — there is no automated application path (that would be LLM-014, deferred
// pending per-agent command keys + replay resistance). validation_status records the result
// of the deterministic LLM-013 patch check, which runs before persistence.
type LLMSuggestion struct {
	SuggestionID          string    `json:"suggestion_id"`
	JobID                 string    `json:"job_id"`
	FindingID             string    `json:"finding_id"`
	RecommendationType    string    `json:"recommendation_type"`
	TargetAlgorithm       string    `json:"target_algorithm"`
	CandidatePatch        string    `json:"candidate_patch,omitempty"`
	Assumptions           []string  `json:"assumptions"`
	CompatibilityNotes    string    `json:"compatibility_notes"`
	ValidationRequired    []string  `json:"validation_required"`
	ValidationStatus      string    `json:"validation_status"` // "passed" | "failed"
	ValidationDetail      string    `json:"validation_detail,omitempty"`
	HumanApprovalRequired bool      `json:"human_approval_required"` // always true
	Confidence            float64   `json:"confidence"`
	Model                 string    `json:"model"`
	PromptVersion         string    `json:"prompt_version"`
	CreatedAt             time.Time `json:"created_at"`
	// Human review of the suggestion — advisory only; recording a decision never applies
	// the patch (authority inversion, parallels LLMVerdict review).
	ReviewDecision string     `json:"review_decision,omitempty"` // "" | "approved" | "rejected"
	ReviewedBy     string     `json:"reviewed_by,omitempty"`
	ReviewedAt     *time.Time `json:"reviewed_at,omitempty"`
	ReviewNote     string     `json:"review_note,omitempty"`
}

// LLMModelUsage aggregates provenance for one model (LLM-023). Cost is applied by the
// caller (the DB layer holds no pricing).
type LLMModelUsage struct {
	Model        string `json:"model"`
	Calls        int    `json:"calls"`
	TokensIn     int    `json:"tokens_input"`
	TokensOut    int    `json:"tokens_output"`
	AvgLatencyMS int    `json:"avg_latency_ms"`
}

// LLMUsage is the raw usage rollup from llm_provenance + llm_analysis_jobs (LLM-023).
type LLMUsage struct {
	ByModel      []LLMModelUsage `json:"by_model"`
	JobsByStatus map[string]int  `json:"jobs_by_status"`
}

type AgilityMetrics struct {
	MetricID                   string    `json:"metric_id"`
	HostUUID                   string    `json:"host_uuid"`
	MeasurementDate            time.Time `json:"measurement_date"`
	TTSADays                   *float64  `json:"ttsa_days,omitempty"`
	HardcodeIndex              float64   `json:"hardcode_index"`
	NegotiationCoverage        float64   `json:"negotiation_coverage"`
	ProfileAdoptionLatencyDays *float64  `json:"profile_adoption_latency_days,omitempty"`
	BlastRadiusScore           float64   `json:"blast_radius_score"`
	MeasuredAt                 time.Time `json:"measured_at"`
}

type WavePlan struct {
	PlanID            string     `json:"plan_id"`
	Name              string     `json:"name"`
	Description       string     `json:"description"`
	WaveNumber        int        `json:"wave_number"`
	AssetIDs          []string   `json:"asset_ids"`
	AlgorithmTargets  []string   `json:"algorithm_targets"`
	StartDate         *time.Time `json:"start_date,omitempty"`
	TargetDate        *time.Time `json:"target_date,omitempty"`
	Status            string     `json:"status"`
	CreatedBy         string     `json:"created_by"`
	CreatedAt         time.Time  `json:"created_at"`
	UpdatedAt         time.Time  `json:"updated_at"`
	CanaryTargets     []string   `json:"canary_targets,omitempty" db:"canary_targets"`
	MaintenanceWindow string     `json:"maintenance_window,omitempty" db:"maintenance_window"`
	ApprovalPolicy    string     `json:"approval_policy,omitempty" db:"approval_policy"`
	BudgetHours       float64    `json:"budget_hours,omitempty" db:"budget_hours"`
	ActualHours       float64    `json:"actual_hours,omitempty" db:"actual_hours"`
	ComponentCount    int        `json:"component_count,omitempty" db:"component_count"`
	// DependsOn lists plan_ids that must reach "completed" before this wave may
	// be activated (WP-022 dependency graph). Used for cycle detection and
	// dependency-safe activation ordering.
	DependsOn []string `json:"depends_on,omitempty" db:"depends_on"`
	// TenantID scopes the plan to a tenant (WP-020); defaults to "default".
	TenantID string `json:"tenant_id,omitempty" db:"tenant_id"`
	// Rollback campaign state (JT-047): set when a wave is rolled back manually
	// or automatically after canary failures; rolled_back is a terminal status.
	RolledBackAt   *time.Time `json:"rolled_back_at,omitempty" db:"rolled_back_at"`
	RolledBackBy   string     `json:"rolled_back_by,omitempty" db:"rolled_back_by"`
	RollbackReason string     `json:"rollback_reason,omitempty" db:"rollback_reason"`
	// Canary evaluation state: "", promoted, auto_rolled_back or manual_rollback.
	CanaryDecision    string     `json:"canary_decision,omitempty" db:"canary_decision"`
	CanaryEvaluatedAt *time.Time `json:"canary_evaluated_at,omitempty" db:"canary_evaluated_at"`
}

type FindingLifecycleEvent struct {
	EventID    string    `json:"event_id"`
	FindingID  string    `json:"finding_id"`
	HostUUID   string    `json:"host_uuid"`
	EventType  string    `json:"event_type"`
	FromStatus string    `json:"from_status"`
	ToStatus   string    `json:"to_status"`
	Actor      string    `json:"actor"`
	Reason     string    `json:"reason"`
	OccurredAt time.Time `json:"occurred_at"`
}

func NewPostgres(ctx context.Context, cfg PostgresConfig) (*Postgres, error) {
	if cfg.DatabaseURL == "" {
		return nil, errors.New("database URL is required")
	}
	poolCfg, err := pgxpool.ParseConfig(cfg.DatabaseURL)
	if err != nil {
		return nil, err
	}
	if cfg.MaxConns > 0 {
		poolCfg.MaxConns = int32(cfg.MaxConns)
	} else {
		poolCfg.MaxConns = 25
	}
	if cfg.MinConns > 0 {
		poolCfg.MinConns = int32(cfg.MinConns)
	} else {
		poolCfg.MinConns = 5
	}
	if cfg.MaxConnLifetime > 0 {
		poolCfg.MaxConnLifetime = cfg.MaxConnLifetime
	}
	if cfg.MaxConnIdleTime > 0 {
		poolCfg.MaxConnIdleTime = cfg.MaxConnIdleTime
	}
	if cfg.StatementTimeoutMs > 0 {
		if poolCfg.ConnConfig.RuntimeParams == nil {
			poolCfg.ConnConfig.RuntimeParams = map[string]string{}
		}
		poolCfg.ConnConfig.RuntimeParams["statement_timeout"] = fmt.Sprintf("%dms", cfg.StatementTimeoutMs)
	}

	pool, err := pgxpool.NewWithConfig(ctx, poolCfg)
	if err != nil {
		return nil, err
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	stallSeconds := cfg.StallSeconds
	if stallSeconds <= 0 {
		stallSeconds = 300
	}
	return &Postgres{pool: pool, stallSeconds: stallSeconds, databaseURL: cfg.DatabaseURL}, nil
}

func (p *Postgres) Close() {
	p.pool.Close()
}

// PoolStats is a snapshot of the pgx connection pool for the /metrics endpoint
// (OPS-006). Kept as a plain struct so callers don't import pgxpool.
type PoolStats struct {
	Acquired int32
	Idle     int32
	Total    int32
	Max      int32
}

// PoolStat returns current connection-pool utilization (OPS-006).
func (p *Postgres) PoolStat() PoolStats {
	s := p.pool.Stat()
	return PoolStats{
		Acquired: s.AcquiredConns(),
		Idle:     s.IdleConns(),
		Total:    s.TotalConns(),
		Max:      s.MaxConns(),
	}
}

// FindingStatusCount is one (severity, status) bucket of the findings inventory.
type FindingStatusCount struct {
	Severity int
	Status   string
	Count    int64
}

// FindingSeverityStatusCounts groups findings by severity and status for the
// labeled janus_findings_total{severity,status} metric (OPS-006).
func (p *Postgres) FindingSeverityStatusCounts(ctx context.Context) ([]FindingStatusCount, error) {
	rows, err := p.pool.Query(ctx,
		`SELECT severity, status, COUNT(*) FROM crypto_findings GROUP BY severity, status ORDER BY severity, status`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FindingStatusCount
	for rows.Next() {
		var c FindingStatusCount
		if err := rows.Scan(&c.Severity, &c.Status, &c.Count); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (p *Postgres) Ping(ctx context.Context) error {
	return p.pool.Ping(ctx)
}

// migration represents a versioned database schema migration.
type migration struct {
	Version     int
	Description string
	SQL         string
}

// migrations defines all schema versions in order. New migrations are appended.
var migrations = []migration{
	{1, "Initial schema: assets, telemetry_payloads, crypto_findings, migration_transactions", schemaSQL},
	{2, "Add finding status/metadata columns", `
ALTER TABLE crypto_findings ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'open';
ALTER TABLE crypto_findings ADD COLUMN IF NOT EXISTS updated_by TEXT NOT NULL DEFAULT '';
ALTER TABLE crypto_findings ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT now();
ALTER TABLE crypto_findings ADD COLUMN IF NOT EXISTS confidence DOUBLE PRECISION NOT NULL DEFAULT 0.82;
ALTER TABLE migration_transactions ADD COLUMN IF NOT EXISTS observed_tls JSONB;
`},
	{3, "Add asset telemetry columns", `
ALTER TABLE assets ADD COLUMN IF NOT EXISTS scan_progress INTEGER NOT NULL DEFAULT 0;
ALTER TABLE assets ADD COLUMN IF NOT EXISTS current_scan_path TEXT NOT NULL DEFAULT '';
ALTER TABLE assets ADD COLUMN IF NOT EXISTS cpu_usage DOUBLE PRECISION NOT NULL DEFAULT 0.0;
ALTER TABLE assets ADD COLUMN IF NOT EXISTS mem_usage DOUBLE PRECISION NOT NULL DEFAULT 0.0;
ALTER TABLE assets ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'offline';
ALTER TABLE assets ADD COLUMN IF NOT EXISTS total_files_scanned INTEGER NOT NULL DEFAULT 0;
`},
	{4, "Fleet management tables", `
CREATE TABLE IF NOT EXISTS fleet_configs (
  config_id TEXT PRIMARY KEY,
  exclude_dirs TEXT NOT NULL DEFAULT '',
  min_key_size INTEGER NOT NULL DEFAULT 2048,
  scan_schedule TEXT NOT NULL DEFAULT 'daily',
  llm_api_key TEXT NOT NULL DEFAULT '',
  llm_api_url TEXT NOT NULL DEFAULT 'https://api.openai.com/v1',
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS config_profiles (
  profile_id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  exclude_dirs TEXT NOT NULL DEFAULT '',
  min_key_size INTEGER NOT NULL DEFAULT 2048,
  scan_schedule TEXT NOT NULL DEFAULT 'daily',
  llm_api_key TEXT NOT NULL DEFAULT '',
  llm_api_url TEXT NOT NULL DEFAULT 'https://api.openai.com/v1',
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS agent_profile_mappings (
  host_uuid TEXT PRIMARY KEY REFERENCES assets(host_uuid) ON DELETE CASCADE,
  profile_id TEXT NOT NULL REFERENCES config_profiles(profile_id) ON DELETE CASCADE,
  mapped_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
`},
	{5, "Audit, diagnostics, webhooks, retention tables", `
CREATE TABLE IF NOT EXISTS audit_logs (
  log_id TEXT PRIMARY KEY,
  username TEXT NOT NULL,
  action TEXT NOT NULL,
  details TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS agent_diagnostics (
  host_uuid TEXT PRIMARY KEY REFERENCES assets(host_uuid) ON DELETE CASCADE,
  logs TEXT NOT NULL DEFAULT '',
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS fleet_webhooks (
  webhook_id TEXT PRIMARY KEY,
  url TEXT NOT NULL,
  secret_token TEXT NOT NULL DEFAULT '',
  active INTEGER NOT NULL DEFAULT 1,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS fleet_retention_policies (
  policy_key TEXT PRIMARY KEY,
  retention_days INTEGER NOT NULL DEFAULT 90,
  auto_purge INTEGER NOT NULL DEFAULT 1,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
`},
	{6, "Advanced settings table", `
CREATE TABLE IF NOT EXISTS advanced_settings (
  setting_key TEXT PRIMARY KEY,
  setting_value JSONB NOT NULL DEFAULT '{}',
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
`},
	{7, "Webhook failure tracking", `
	ALTER TABLE fleet_webhooks ADD COLUMN IF NOT EXISTS failure_count INTEGER NOT NULL DEFAULT 0;
	ALTER TABLE fleet_webhooks ADD COLUMN IF NOT EXISTS last_failure TIMESTAMPTZ;
`},
	{8, "Finding outcomes for confidence analysis", `
CREATE TABLE IF NOT EXISTS finding_outcomes (
  outcome_id TEXT PRIMARY KEY,
  finding_id TEXT NOT NULL,
  was_real_finding BOOLEAN NOT NULL,
  operator_feedback TEXT NOT NULL DEFAULT '',
  recorded_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
`},
	{9, "Advisory cache for third-party vulnerability lookups", `
CREATE TABLE IF NOT EXISTS advisory_cache (
  cve_id TEXT NOT NULL,
  source TEXT NOT NULL,
  package_name TEXT NOT NULL,
  package_version TEXT NOT NULL,
  ecosystem TEXT NOT NULL,
  advisory_data JSONB NOT NULL DEFAULT '{}',
  cached_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (cve_id, source)
);
CREATE INDEX IF NOT EXISTS idx_advisory_cache_lookup ON advisory_cache(package_name, package_version, ecosystem);
`},
	{10, "Agent fleet identity and immutable scan history", `
ALTER TABLE assets ADD COLUMN IF NOT EXISTS agent_version TEXT NOT NULL DEFAULT '';
ALTER TABLE assets ADD COLUMN IF NOT EXISTS observed_ip TEXT NOT NULL DEFAULT '';
ALTER TABLE assets ADD COLUMN IF NOT EXISTS dns_name TEXT NOT NULL DEFAULT '';
ALTER TABLE assets ADD COLUMN IF NOT EXISTS first_registered_at TIMESTAMPTZ NOT NULL DEFAULT now();
ALTER TABLE assets ADD COLUMN IF NOT EXISTS last_registered_at TIMESTAMPTZ NOT NULL DEFAULT now();

CREATE TABLE IF NOT EXISTS agent_connection_sessions (
  session_id TEXT PRIMARY KEY,
  host_uuid TEXT NOT NULL REFERENCES assets(host_uuid) ON DELETE CASCADE,
  connected_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  disconnected_at TIMESTAMPTZ,
  last_seen TIMESTAMPTZ NOT NULL DEFAULT now(),
  observed_ip TEXT NOT NULL DEFAULT '',
  agent_version TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'online'
);
CREATE TABLE IF NOT EXISTS scan_runs (
  scan_id TEXT PRIMARY KEY,
  host_uuid TEXT NOT NULL REFERENCES assets(host_uuid) ON DELETE CASCADE,
  agent_version TEXT NOT NULL DEFAULT '',
  os_name TEXT NOT NULL DEFAULT '',
  os_version TEXT NOT NULL DEFAULT '',
  observed_ip TEXT NOT NULL DEFAULT '',
  scan_started TIMESTAMPTZ NOT NULL,
  scan_finished TIMESTAMPTZ NOT NULL,
  received_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  status TEXT NOT NULL DEFAULT 'completed',
  component_count INTEGER NOT NULL DEFAULT 0,
  finding_count INTEGER NOT NULL DEFAULT 0,
  critical_count INTEGER NOT NULL DEFAULT 0,
  high_count INTEGER NOT NULL DEFAULT 0,
  max_severity INTEGER NOT NULL DEFAULT 0,
  network_observation_count INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS finding_occurrences (
  occurrence_id TEXT PRIMARY KEY,
  scan_id TEXT NOT NULL REFERENCES scan_runs(scan_id) ON DELETE CASCADE,
  finding_id TEXT NOT NULL,
  host_uuid TEXT NOT NULL REFERENCES assets(host_uuid) ON DELETE CASCADE,
  severity INTEGER NOT NULL,
  title TEXT NOT NULL,
  description TEXT NOT NULL,
  asset_ref TEXT NOT NULL,
  algorithm TEXT NOT NULL,
  policy_rule_id TEXT NOT NULL,
  migration_profile TEXT NOT NULL,
  evidence_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
  confidence DOUBLE PRECISION NOT NULL DEFAULT 0.82,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS agent_progress_events (
  event_id TEXT PRIMARY KEY,
  host_uuid TEXT NOT NULL REFERENCES assets(host_uuid) ON DELETE CASCADE,
  scan_id TEXT,
  progress INTEGER NOT NULL DEFAULT 0,
  current_path TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT '',
  files_processed INTEGER NOT NULL DEFAULT 0,
  cpu_usage DOUBLE PRECISION NOT NULL DEFAULT 0,
  mem_usage DOUBLE PRECISION NOT NULL DEFAULT 0,
  recorded_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_assets_fleet_last_seen ON assets(last_seen DESC);
CREATE INDEX IF NOT EXISTS idx_assets_fleet_status ON assets(status, last_seen DESC);
CREATE INDEX IF NOT EXISTS idx_assets_fleet_os ON assets(os_name, os_version);
CREATE INDEX IF NOT EXISTS idx_connections_host_time ON agent_connection_sessions(host_uuid, connected_at DESC);
CREATE INDEX IF NOT EXISTS idx_scan_runs_host_time ON scan_runs(host_uuid, scan_finished DESC);
CREATE INDEX IF NOT EXISTS idx_scan_runs_severity_time ON scan_runs(max_severity DESC, scan_finished DESC);
CREATE INDEX IF NOT EXISTS idx_occurrences_scan_severity ON finding_occurrences(scan_id, severity DESC);
CREATE INDEX IF NOT EXISTS idx_occurrences_host_time ON finding_occurrences(host_uuid, created_at DESC);
`},
	{11, "Backfill historical scan summaries and current finding provenance", `
INSERT INTO scan_runs (scan_id, host_uuid, agent_version, os_name, os_version, observed_ip, scan_started, scan_finished, received_at, status, component_count, finding_count, critical_count, high_count, max_severity, network_observation_count)
SELECT tp.telemetry_id, tp.host_uuid, a.agent_version, a.os_name, a.os_version, a.observed_ip,
       tp.scan_started, tp.scan_finished, tp.received_at, 'completed', tp.component_count, tp.finding_count,
       COALESCE((SELECT count(*) FROM crypto_findings cf WHERE cf.telemetry_id=tp.telemetry_id AND cf.severity>=5),0),
       COALESCE((SELECT count(*) FROM crypto_findings cf WHERE cf.telemetry_id=tp.telemetry_id AND cf.severity=4),0),
       COALESCE((SELECT max(severity) FROM crypto_findings cf WHERE cf.telemetry_id=tp.telemetry_id),0),
       tp.network_observation_count
FROM telemetry_payloads tp JOIN assets a ON a.host_uuid=tp.host_uuid
ON CONFLICT (scan_id) DO NOTHING;
INSERT INTO finding_occurrences (occurrence_id, scan_id, finding_id, host_uuid, severity, title, description, asset_ref, algorithm, policy_rule_id, migration_profile, evidence_ids, confidence, created_at)
SELECT cf.telemetry_id || ':' || cf.finding_id, cf.telemetry_id, cf.finding_id, cf.host_uuid, cf.severity, cf.title, cf.description,
       cf.asset_ref, cf.algorithm, cf.policy_rule_id, cf.migration_profile, cf.evidence_ids, cf.confidence, cf.created_at
FROM crypto_findings cf
ON CONFLICT (occurrence_id) DO NOTHING;
`},
	{12, "Normalize scan components for indexed contextual queries", `
CREATE TABLE IF NOT EXISTS scan_components (
  scan_id TEXT NOT NULL REFERENCES scan_runs(scan_id) ON DELETE CASCADE,
  host_uuid TEXT NOT NULL REFERENCES assets(host_uuid) ON DELETE CASCADE,
  bom_ref TEXT NOT NULL,
  name TEXT NOT NULL,
  version TEXT NOT NULL DEFAULT '',
  component_type TEXT NOT NULL DEFAULT '',
  file_path TEXT NOT NULL DEFAULT '',
  language TEXT NOT NULL DEFAULT '',
  algorithms JSONB NOT NULL DEFAULT '[]'::jsonb,
  dependencies JSONB NOT NULL DEFAULT '[]'::jsonb,
  reachable BOOLEAN NOT NULL DEFAULT false,
  scan_finished TIMESTAMPTZ NOT NULL,
  PRIMARY KEY (scan_id, bom_ref)
);
CREATE INDEX IF NOT EXISTS idx_scan_components_host_time ON scan_components(host_uuid, scan_finished DESC);
CREATE INDEX IF NOT EXISTS idx_scan_components_file ON scan_components(file_path);
`},
	{13, "Durable agent command queue", `
CREATE TABLE IF NOT EXISTS agent_commands (
  command_id TEXT PRIMARY KEY,
  host_uuid TEXT NOT NULL REFERENCES assets(host_uuid) ON DELETE CASCADE,
  command_payload JSONB NOT NULL,
  status TEXT NOT NULL DEFAULT 'queued',
  queued_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  delivered_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_agent_commands_delivery ON agent_commands(host_uuid, status, queued_at);
`},
	{14, "Separate managed agents from synthetic scan identities", `
ALTER TABLE assets ADD COLUMN IF NOT EXISTS managed_agent BOOLEAN NOT NULL DEFAULT true;
UPDATE assets SET managed_agent=false WHERE host_uuid='ci-cd-runner';
CREATE INDEX IF NOT EXISTS idx_assets_managed_last_seen ON assets(managed_agent, last_seen DESC);
`},
	{15, "Track command completion and per-agent scan configuration", `
ALTER TABLE agent_commands ADD COLUMN IF NOT EXISTS completed_at TIMESTAMPTZ;
CREATE TABLE IF NOT EXISTS agent_scan_configs (
  host_uuid TEXT PRIMARY KEY REFERENCES assets(host_uuid) ON DELETE CASCADE,
  config JSONB NOT NULL DEFAULT '{}'::jsonb,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
`},
	{16, "Remove fabricated reconnect sessions", `
DELETE FROM agent_connection_sessions WHERE status='reconnected';
`},
	{17, "Compact duplicate idle progress events", `
DELETE FROM agent_progress_events older
USING agent_progress_events newer
WHERE older.host_uuid=newer.host_uuid
  AND older.status='Idle' AND newer.status='Idle'
  AND older.progress=newer.progress
  AND older.current_path=newer.current_path
  AND older.files_processed=newer.files_processed
  AND older.recorded_at < newer.recorded_at;
CREATE INDEX IF NOT EXISTS idx_agent_progress_host_time ON agent_progress_events(host_uuid, recorded_at DESC);
`},
	{18, "LLM analysis job queue", `
CREATE TABLE IF NOT EXISTS llm_analysis_jobs (
  job_id TEXT PRIMARY KEY,
  finding_id TEXT NOT NULL,
  job_type TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'queued',
  error_msg TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  started_at TIMESTAMPTZ,
  completed_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_llm_jobs_finding ON llm_analysis_jobs(finding_id);
CREATE INDEX IF NOT EXISTS idx_llm_jobs_status ON llm_analysis_jobs(status, created_at DESC);
`},
	{19, "LLM structured verdicts", `
CREATE TABLE IF NOT EXISTS llm_verdicts (
  verdict_id TEXT PRIMARY KEY,
  job_id TEXT NOT NULL REFERENCES llm_analysis_jobs(job_id) ON DELETE CASCADE,
  finding_id TEXT NOT NULL,
  verdict TEXT NOT NULL,
  adjusted_severity INTEGER,
  confidence DOUBLE PRECISION NOT NULL DEFAULT 0.0,
  reasoning TEXT NOT NULL DEFAULT '',
  evidence_citations JSONB NOT NULL DEFAULT '[]'::jsonb,
  abstention_reason TEXT NOT NULL DEFAULT '',
  model TEXT NOT NULL DEFAULT '',
  prompt_version TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_llm_verdicts_job ON llm_verdicts(job_id);
CREATE INDEX IF NOT EXISTS idx_llm_verdicts_finding ON llm_verdicts(finding_id, created_at DESC);
`},
	{20, "LLM call provenance audit trail", `
CREATE TABLE IF NOT EXISTS llm_provenance (
  provenance_id TEXT PRIMARY KEY,
  job_id TEXT NOT NULL REFERENCES llm_analysis_jobs(job_id) ON DELETE CASCADE,
  finding_id TEXT NOT NULL,
  provider TEXT NOT NULL DEFAULT '',
  model TEXT NOT NULL DEFAULT '',
  prompt_name TEXT NOT NULL DEFAULT '',
  prompt_version TEXT NOT NULL DEFAULT '',
  input_hash TEXT NOT NULL DEFAULT '',
  output_hash TEXT NOT NULL DEFAULT '',
  tokens_in INTEGER NOT NULL DEFAULT 0,
  tokens_out INTEGER NOT NULL DEFAULT 0,
  latency_ms INTEGER NOT NULL DEFAULT 0,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_llm_provenance_job ON llm_provenance(job_id);
CREATE INDEX IF NOT EXISTS idx_llm_provenance_finding ON llm_provenance(finding_id);
`},
	{21, "Crypto agility metrics per host", `
CREATE TABLE IF NOT EXISTS agility_metrics (
  metric_id TEXT PRIMARY KEY,
  host_uuid TEXT NOT NULL REFERENCES assets(host_uuid) ON DELETE CASCADE,
  measurement_date DATE NOT NULL,
  ttsa_days DOUBLE PRECISION,
  hardcode_index DOUBLE PRECISION NOT NULL DEFAULT 0.0,
  negotiation_coverage DOUBLE PRECISION NOT NULL DEFAULT 0.0,
  profile_adoption_latency_days DOUBLE PRECISION,
  blast_radius_score DOUBLE PRECISION NOT NULL DEFAULT 0.0,
  measured_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (host_uuid, measurement_date)
);
CREATE INDEX IF NOT EXISTS idx_agility_metrics_host ON agility_metrics(host_uuid, measurement_date DESC);
`},
	{22, "Migration wave plans", `
CREATE TABLE IF NOT EXISTS wave_plans (
  plan_id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  wave_number INTEGER NOT NULL DEFAULT 1,
  asset_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
  algorithm_targets JSONB NOT NULL DEFAULT '[]'::jsonb,
  start_date DATE,
  target_date DATE,
  status TEXT NOT NULL DEFAULT 'planned',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_wave_plans_status ON wave_plans(status, wave_number);
`},
	{23, "Finding occurrence lifecycle tracking (WP-013)", `
ALTER TABLE finding_occurrences
  ADD COLUMN IF NOT EXISTS detection_method TEXT NOT NULL DEFAULT 'regex_match',
  ADD COLUMN IF NOT EXISTS resolved_at TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS reopened_at TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS reopen_count INTEGER NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS idx_occurrences_finding_time ON finding_occurrences(finding_id, created_at DESC);
CREATE TABLE IF NOT EXISTS finding_lifecycle_events (
  event_id TEXT PRIMARY KEY,
  finding_id TEXT NOT NULL,
  host_uuid TEXT NOT NULL REFERENCES assets(host_uuid) ON DELETE CASCADE,
  event_type TEXT NOT NULL,
  from_status TEXT NOT NULL DEFAULT '',
  to_status TEXT NOT NULL,
  actor TEXT NOT NULL DEFAULT 'system',
  reason TEXT NOT NULL DEFAULT '',
  occurred_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_lifecycle_finding ON finding_lifecycle_events(finding_id, occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_lifecycle_host ON finding_lifecycle_events(host_uuid, occurred_at DESC);
`},
	{24, "TLS certificate health tracking (WP-018)", `
CREATE TABLE IF NOT EXISTS tls_certificates (
  cert_id TEXT PRIMARY KEY,
  host_uuid TEXT NOT NULL REFERENCES assets(host_uuid) ON DELETE CASCADE,
  target TEXT NOT NULL,
  protocol_version TEXT NOT NULL DEFAULT '',
  cipher_suite TEXT NOT NULL DEFAULT '',
  subject TEXT NOT NULL DEFAULT '',
  issuer TEXT NOT NULL DEFAULT '',
  not_after TIMESTAMPTZ,
  last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  scan_id TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_tls_certs_expiry ON tls_certificates(not_after) WHERE not_after IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_tls_certs_host ON tls_certificates(host_uuid, last_seen_at DESC);
`},
	{25, "Wave plan canary/maintenance/approval fields (WP-022)", `
ALTER TABLE wave_plans
  ADD COLUMN IF NOT EXISTS canary_targets TEXT[] DEFAULT '{}',
  ADD COLUMN IF NOT EXISTS maintenance_window TEXT DEFAULT '',
  ADD COLUMN IF NOT EXISTS approval_policy TEXT DEFAULT 'operator' CHECK (approval_policy IN ('auto','operator','admin'));
`},
	{26, "Finding reopen tracking columns (WP-013)", `
ALTER TABLE crypto_findings ADD COLUMN IF NOT EXISTS reopen_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE crypto_findings ADD COLUMN IF NOT EXISTS reopened_at TIMESTAMPTZ;
`},
	{27, "Wave plan budget and effort tracking (WP-022)", `
ALTER TABLE wave_plans
ADD COLUMN IF NOT EXISTS budget_hours FLOAT8 DEFAULT 0,
ADD COLUMN IF NOT EXISTS actual_hours FLOAT8 DEFAULT 0,
ADD COLUMN IF NOT EXISTS component_count INTEGER DEFAULT 0;
`},
	{28, "Wave plan dependency graph (WP-022)", `
ALTER TABLE wave_plans
ADD COLUMN IF NOT EXISTS depends_on JSONB NOT NULL DEFAULT '[]'::jsonb;
`},
	{29, "Credential overrides for runtime password change (AUTH-002)", `
CREATE TABLE IF NOT EXISTS credential_overrides (
    username      TEXT PRIMARY KEY,
    password_hash TEXT NOT NULL,
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
`},
	{30, "LLM verdict human review (LLM-022)", `
ALTER TABLE llm_verdicts
  ADD COLUMN IF NOT EXISTS review_decision TEXT NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS reviewed_by TEXT NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS reviewed_at TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS review_note TEXT NOT NULL DEFAULT '';
`},
	{31, "Agent files-skipped heartbeat field (OPS-007)", `
ALTER TABLE assets ADD COLUMN IF NOT EXISTS files_skipped INTEGER NOT NULL DEFAULT 0;
`},
	{32, "Finding comments + assignment/SLA (UX-003)", `
CREATE TABLE IF NOT EXISTS finding_comments (
  comment_id TEXT PRIMARY KEY,
  finding_id TEXT NOT NULL,
  actor TEXT NOT NULL DEFAULT '',
  body TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_finding_comments ON finding_comments(finding_id, created_at);
CREATE TABLE IF NOT EXISTS finding_assignments (
  finding_id TEXT PRIMARY KEY,
  assigned_to TEXT NOT NULL DEFAULT '',
  due_date DATE,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
`},
	{33, "LLM remediation suggestions (LLM-011/013)", `
CREATE TABLE IF NOT EXISTS llm_suggestions (
  suggestion_id TEXT PRIMARY KEY,
  job_id TEXT NOT NULL REFERENCES llm_analysis_jobs(job_id) ON DELETE CASCADE,
  finding_id TEXT NOT NULL,
  recommendation_type TEXT NOT NULL DEFAULT '',
  target_algorithm TEXT NOT NULL DEFAULT '',
  candidate_patch TEXT NOT NULL DEFAULT '',
  assumptions JSONB NOT NULL DEFAULT '[]'::jsonb,
  compatibility_notes TEXT NOT NULL DEFAULT '',
  validation_required JSONB NOT NULL DEFAULT '[]'::jsonb,
  validation_status TEXT NOT NULL DEFAULT '',
  validation_detail TEXT NOT NULL DEFAULT '',
  human_approval_required BOOLEAN NOT NULL DEFAULT true,
  confidence DOUBLE PRECISION NOT NULL DEFAULT 0.0,
  model TEXT NOT NULL DEFAULT '',
  prompt_version TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  review_decision TEXT NOT NULL DEFAULT '',
  reviewed_by TEXT NOT NULL DEFAULT '',
  reviewed_at TIMESTAMPTZ,
  review_note TEXT NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_llm_suggestions_job ON llm_suggestions(job_id);
CREATE INDEX IF NOT EXISTS idx_llm_suggestions_finding ON llm_suggestions(finding_id, created_at DESC);
`},
	{34, "Tamper-evident audit log: per-entry hash chain (FEAT-AUDIT-TAMPER)", `
ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS seq BIGSERIAL;
ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS prev_hash TEXT NOT NULL DEFAULT '';
ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS entry_hash TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS idx_audit_logs_seq ON audit_logs(seq);
`},
	{35, "Per-agent identity credentials (WP-029 P1)", `
CREATE TABLE IF NOT EXISTS agent_credentials (
  agent_id        TEXT PRIMARY KEY,
  host_uuid       TEXT,
  key_mode        TEXT NOT NULL DEFAULT 'derived',
  key_enc         BYTEA,
  status          TEXT NOT NULL DEFAULT 'active',
  label           TEXT NOT NULL DEFAULT '',
  enrolled_by     TEXT NOT NULL DEFAULT '',
  enrolled_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_auth_at    TIMESTAMPTZ,
  revoked_at      TIMESTAMPTZ,
  revoked_reason  TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_agent_credentials_status ON agent_credentials(status);
`},
	{36, "Compliance exception workflow (WP-017)", `
CREATE TABLE IF NOT EXISTS compliance_exceptions (
  exception_id  TEXT PRIMARY KEY,
  rule_id       TEXT NOT NULL,
  asset_ref     TEXT NOT NULL DEFAULT '',
  reason        TEXT NOT NULL,
  requested_by  TEXT NOT NULL DEFAULT '',
  approved_by   TEXT NOT NULL DEFAULT '',
  status        TEXT NOT NULL DEFAULT 'active',
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at    TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_compliance_exceptions_rule ON compliance_exceptions(rule_id, status);
`},
	{37, "Multi-tenancy foundation: tenants + asset tenant scoping (WP-020)", `
CREATE TABLE IF NOT EXISTS tenants (
  tenant_id   TEXT PRIMARY KEY,
  name        TEXT NOT NULL DEFAULT '',
  status      TEXT NOT NULL DEFAULT 'active',
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
INSERT INTO tenants (tenant_id, name) VALUES ('default', 'Default Tenant') ON CONFLICT DO NOTHING;
ALTER TABLE assets ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL DEFAULT 'default';
CREATE INDEX IF NOT EXISTS idx_assets_tenant ON assets(tenant_id);
`},
	{38, "Per-agent tenant assignment (WP-020)", `
ALTER TABLE agent_credentials ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL DEFAULT 'default';
`},
	{39, "Wave-plan tenant scoping (WP-020)", `
ALTER TABLE wave_plans ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL DEFAULT 'default';
CREATE INDEX IF NOT EXISTS idx_wave_plans_tenant ON wave_plans(tenant_id);
`},
	{40, "Shared single-use WebSocket tickets for HA replicas", `
CREATE TABLE IF NOT EXISTS ws_tickets (
  ticket_id   TEXT PRIMARY KEY,
  username    TEXT NOT NULL,
  role        TEXT NOT NULL,
  tenant      TEXT NOT NULL DEFAULT 'default',
  expires_at  TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ws_tickets_expires ON ws_tickets(expires_at);
`},
	{41, "Durable migration command delivery queue (HA)", `
ALTER TABLE migration_transactions ADD COLUMN IF NOT EXISTS command_payload JSONB;
ALTER TABLE migration_transactions ADD COLUMN IF NOT EXISTS delivery_status TEXT NOT NULL DEFAULT 'delivered';
ALTER TABLE migration_transactions ADD COLUMN IF NOT EXISTS delivered_at TIMESTAMPTZ;
ALTER TABLE migration_transactions ALTER COLUMN delivery_status SET DEFAULT 'queued';
CREATE INDEX IF NOT EXISTS idx_migration_delivery ON migration_transactions(host_uuid, delivery_status, issued_at) WHERE delivery_status = 'queued';
`},
	{42, "Query indexes for fleet, posture and retention scale", `
CREATE INDEX IF NOT EXISTS idx_assets_tenant_last_seen ON assets(tenant_id, last_seen DESC);
CREATE INDEX IF NOT EXISTS idx_assets_managed_status_seen ON assets(managed_agent, status, last_seen DESC);
CREATE INDEX IF NOT EXISTS idx_findings_host_status_sev ON crypto_findings(host_uuid, status, severity);
CREATE INDEX IF NOT EXISTS idx_findings_status_sev ON crypto_findings(status, severity);
CREATE INDEX IF NOT EXISTS idx_telemetry_host_received ON telemetry_payloads(host_uuid, received_at DESC);
CREATE INDEX IF NOT EXISTS idx_scan_runs_host_finished ON scan_runs(host_uuid, scan_finished DESC);
CREATE INDEX IF NOT EXISTS idx_progress_host_recorded ON agent_progress_events(host_uuid, recorded_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at ON audit_logs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_migrations_host_state ON migration_transactions(host_uuid, state);
`},
	{43, "Versioned remote scan config and command acknowledgements", `
ALTER TABLE agent_scan_configs ADD COLUMN IF NOT EXISTS version BIGINT NOT NULL DEFAULT 1;
ALTER TABLE agent_scan_configs ADD COLUMN IF NOT EXISTS applied_version BIGINT NOT NULL DEFAULT 0;
ALTER TABLE agent_scan_configs ADD COLUMN IF NOT EXISTS applied_at TIMESTAMPTZ;
ALTER TABLE agent_scan_configs ADD COLUMN IF NOT EXISTS last_error TEXT NOT NULL DEFAULT '';
ALTER TABLE agent_scan_configs ADD COLUMN IF NOT EXISTS updated_by TEXT NOT NULL DEFAULT '';
ALTER TABLE agent_commands ADD COLUMN IF NOT EXISTS output TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS idx_agent_commands_host_status ON agent_commands(host_uuid, status, queued_at);
`},
	{44, "One-time agent enrollment tokens", `
CREATE TABLE IF NOT EXISTS agent_enrollment_tokens (
  token_id TEXT PRIMARY KEY,
  token_hash TEXT NOT NULL UNIQUE,
  tenant_id TEXT NOT NULL DEFAULT 'default',
  label TEXT NOT NULL DEFAULT '',
  host_uuid TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at TIMESTAMPTZ NOT NULL,
  used_at TIMESTAMPTZ,
  used_by_agent_id TEXT NOT NULL DEFAULT '',
  revoked_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_agent_enrollment_tokens_expiry ON agent_enrollment_tokens(expires_at);
`},
	{45, "Tenant-scoped webhooks and notification routes/deliveries", `
ALTER TABLE fleet_webhooks ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL DEFAULT 'default';
CREATE INDEX IF NOT EXISTS idx_fleet_webhooks_tenant ON fleet_webhooks(tenant_id, active);
CREATE TABLE IF NOT EXISTS notification_routes (
  route_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL DEFAULT 'default',
  name TEXT NOT NULL,
  channel TEXT NOT NULL,
  target TEXT NOT NULL DEFAULT '',
  config JSONB NOT NULL DEFAULT '{}'::jsonb,
  min_severity INTEGER NOT NULL DEFAULT 5,
  dedup_minutes INTEGER NOT NULL DEFAULT 60,
  quiet_start TEXT NOT NULL DEFAULT '',
  quiet_end TEXT NOT NULL DEFAULT '',
  enabled BOOLEAN NOT NULL DEFAULT true,
  created_by TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_notification_routes_tenant ON notification_routes(tenant_id, enabled);
CREATE TABLE IF NOT EXISTS notification_deliveries (
  delivery_id TEXT PRIMARY KEY,
  route_id TEXT NOT NULL REFERENCES notification_routes(route_id) ON DELETE CASCADE,
  tenant_id TEXT NOT NULL DEFAULT 'default',
  finding_id TEXT NOT NULL DEFAULT '',
  host_uuid TEXT NOT NULL DEFAULT '',
  channel TEXT NOT NULL DEFAULT '',
  severity INTEGER NOT NULL DEFAULT 0,
  subject TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'pending',
  attempts INTEGER NOT NULL DEFAULT 0,
  last_error TEXT NOT NULL DEFAULT '',
  next_attempt_at TIMESTAMPTZ,
  payload JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  delivered_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_notification_deliveries_route_created ON notification_deliveries(route_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_notification_deliveries_tenant_created ON notification_deliveries(tenant_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_notification_deliveries_due ON notification_deliveries(status, next_attempt_at) WHERE status IN ('pending','retrying');
`},
	{46, "Tenant-scoped compliance exceptions with approval workflow", `
ALTER TABLE compliance_exceptions ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL DEFAULT 'default';
CREATE INDEX IF NOT EXISTS idx_compliance_exceptions_tenant ON compliance_exceptions(tenant_id, status, created_at DESC);
`},
	{47, "Tenant-scoped fleet config, profiles and retention policies", `
ALTER TABLE fleet_configs ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL DEFAULT 'default';
CREATE UNIQUE INDEX IF NOT EXISTS idx_fleet_configs_tenant ON fleet_configs(tenant_id);
ALTER TABLE config_profiles ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL DEFAULT 'default';
CREATE INDEX IF NOT EXISTS idx_config_profiles_tenant ON config_profiles(tenant_id, name);
ALTER TABLE fleet_retention_policies ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL DEFAULT 'default';
CREATE UNIQUE INDEX IF NOT EXISTS idx_retention_policies_tenant ON fleet_retention_policies(tenant_id);
`},
	{48, "Local users with MFA, API tokens and login lockout", `
CREATE TABLE IF NOT EXISTS local_users (
  user_id TEXT PRIMARY KEY,
  username TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'viewer',
  tenant_id TEXT NOT NULL DEFAULT 'default',
  status TEXT NOT NULL DEFAULT 'active',
  mfa_secret TEXT NOT NULL DEFAULT '',
  mfa_enabled BOOLEAN NOT NULL DEFAULT false,
  failed_attempts INTEGER NOT NULL DEFAULT 0,
  locked_until TIMESTAMPTZ,
  last_login_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_local_users_tenant ON local_users(tenant_id, status);
CREATE TABLE IF NOT EXISTS api_tokens (
  token_id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  token_prefix TEXT NOT NULL DEFAULT '',
  token_hash TEXT NOT NULL UNIQUE,
  role TEXT NOT NULL DEFAULT 'viewer',
  tenant_id TEXT NOT NULL DEFAULT 'default',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at TIMESTAMPTZ,
  revoked_at TIMESTAMPTZ,
  last_used_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_api_tokens_tenant ON api_tokens(tenant_id, revoked_at);
CREATE INDEX IF NOT EXISTS idx_api_tokens_hash ON api_tokens(token_hash);
`},
	{49, "Tenant-scoped audit log queries", `
ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL DEFAULT 'default';
CREATE INDEX IF NOT EXISTS idx_audit_logs_tenant_seq ON audit_logs(tenant_id, seq DESC);
`},
	{50, "Tenant-scoped policy profiles and activation", `
CREATE TABLE IF NOT EXISTS tenant_policy_profiles (
  tenant_id    TEXT NOT NULL,
  version      TEXT NOT NULL,
  profile_json TEXT NOT NULL,
  updated_by   TEXT NOT NULL DEFAULT '',
  updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, version)
);
CREATE TABLE IF NOT EXISTS tenant_policy_state (
  tenant_id      TEXT PRIMARY KEY,
  active_version TEXT NOT NULL,
  updated_by     TEXT NOT NULL DEFAULT '',
  updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
`},
	{51, "Per-tenant readiness scoring configuration", `
CREATE TABLE IF NOT EXISTS tenant_readiness_configs (
  tenant_id             TEXT PRIMARY KEY,
  formula_version       TEXT NOT NULL DEFAULT 'readiness-v2',
  critical_penalty      INTEGER NOT NULL DEFAULT 18,
  high_penalty          INTEGER NOT NULL DEFAULT 8,
  medium_penalty        INTEGER NOT NULL DEFAULT 2,
  low_penalty           INTEGER NOT NULL DEFAULT 1,
  stalled_penalty       INTEGER NOT NULL DEFAULT 15,
  remediation_bonus_max INTEGER NOT NULL DEFAULT 20,
  grace_period_days     INTEGER NOT NULL DEFAULT 0,
  updated_by            TEXT NOT NULL DEFAULT '',
  updated_at            TIMESTAMPTZ NOT NULL DEFAULT now()
);
`},
	{52, "Tenant OIDC single sign-on configuration and auth states", `
CREATE TABLE IF NOT EXISTS tenant_oidc_configs (
  tenant_id       TEXT PRIMARY KEY,
  enabled         BOOLEAN NOT NULL DEFAULT true,
  issuer_url      TEXT NOT NULL DEFAULT '',
  client_id       TEXT NOT NULL DEFAULT '',
  client_secret   TEXT NOT NULL DEFAULT '',
  redirect_url    TEXT NOT NULL DEFAULT '',
  scopes          TEXT NOT NULL DEFAULT 'openid profile email',
  allowed_domains TEXT NOT NULL DEFAULT '',
  group_claim     TEXT NOT NULL DEFAULT 'groups',
  admin_group     TEXT NOT NULL DEFAULT '',
  operator_group  TEXT NOT NULL DEFAULT '',
  default_role    TEXT NOT NULL DEFAULT 'viewer',
  updated_by      TEXT NOT NULL DEFAULT '',
  updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS oidc_auth_states (
  state_hash    TEXT PRIMARY KEY,
  tenant_id     TEXT NOT NULL,
  code_verifier TEXT NOT NULL,
  nonce         TEXT NOT NULL,
  redirect_uri  TEXT NOT NULL,
  expires_at    TIMESTAMPTZ NOT NULL,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_oidc_auth_states_expires ON oidc_auth_states(expires_at);
CREATE TABLE IF NOT EXISTS oidc_identities (
  tenant_id     TEXT NOT NULL,
  issuer        TEXT NOT NULL,
  subject       TEXT NOT NULL,
  user_id       TEXT NOT NULL REFERENCES local_users(user_id) ON DELETE CASCADE,
  email         TEXT NOT NULL DEFAULT '',
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_login_at TIMESTAMPTZ,
  PRIMARY KEY (tenant_id, issuer, subject)
);
CREATE INDEX IF NOT EXISTS idx_oidc_identities_user ON oidc_identities(user_id);
`},
	{53, "Query indexes for scale and tenant-scoped search", `
CREATE INDEX IF NOT EXISTS idx_assets_tenant_managed_status_seen ON assets(tenant_id, managed_agent, status, last_seen DESC);
CREATE INDEX IF NOT EXISTS idx_assets_managed_last_seen ON assets(managed_agent, last_seen DESC);
CREATE INDEX IF NOT EXISTS idx_findings_severity_status_created ON crypto_findings(severity, status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_findings_host_status_created ON crypto_findings(host_uuid, status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_finding_occurrences_host_created ON finding_occurrences(host_uuid, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_scan_components_scan_id ON scan_components(scan_id);
CREATE INDEX IF NOT EXISTS idx_agent_diagnostics_updated ON agent_diagnostics(updated_at DESC);
`},
	{54, "Tenant settings: branding, support contacts and quotas", `
CREATE TABLE IF NOT EXISTS tenant_settings (
  tenant_id       TEXT PRIMARY KEY,
  display_name    TEXT NOT NULL DEFAULT '',
  primary_color   TEXT NOT NULL DEFAULT '#11845b',
  support_email   TEXT NOT NULL DEFAULT '',
  support_url     TEXT NOT NULL DEFAULT '',
  max_api_tokens  INTEGER NOT NULL DEFAULT 0,
  max_local_users INTEGER NOT NULL DEFAULT 0,
  updated_by      TEXT NOT NULL DEFAULT '',
  updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
`},
	{55, "SCIM 2.0 user provisioning profiles", `
CREATE TABLE IF NOT EXISTS scim_user_profiles (
  username    TEXT PRIMARY KEY REFERENCES local_users(username) ON DELETE CASCADE,
  external_id TEXT NOT NULL DEFAULT '',
  email       TEXT NOT NULL DEFAULT '',
  updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_scim_user_profiles_external_id ON scim_user_profiles(external_id);
`},
	{56, "Per-tenant agent update rollout policy (channel, rollout percentage, pause)", `
CREATE TABLE IF NOT EXISTS agent_update_policies (
  tenant_id       TEXT PRIMARY KEY,
  channel         TEXT NOT NULL DEFAULT 'stable',
  rollout_percent INTEGER NOT NULL DEFAULT 100,
  paused          BOOLEAN NOT NULL DEFAULT false,
  updated_by      TEXT NOT NULL DEFAULT '',
  updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
`},
	{57, "Asset lifecycle metadata (owner, service, criticality, tags, decommission)", `
CREATE TABLE IF NOT EXISTS asset_metadata (
  host_uuid          TEXT PRIMARY KEY REFERENCES assets(host_uuid) ON DELETE CASCADE,
  owner              TEXT NOT NULL DEFAULT '',
  business_service   TEXT NOT NULL DEFAULT '',
  criticality        TEXT NOT NULL DEFAULT 'medium',
  tags               TEXT[] NOT NULL DEFAULT '{}',
  lifecycle_status   TEXT NOT NULL DEFAULT 'active',
  decommission_reason TEXT NOT NULL DEFAULT '',
  updated_by         TEXT NOT NULL DEFAULT '',
  updated_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_asset_metadata_lifecycle ON asset_metadata(lifecycle_status);
`},
	{58, "Asset metadata history snapshots (change/deletion trail)", `
CREATE TABLE IF NOT EXISTS asset_metadata_history (
  history_id  BIGSERIAL PRIMARY KEY,
  host_uuid   TEXT NOT NULL REFERENCES assets(host_uuid) ON DELETE CASCADE,
  action      TEXT NOT NULL DEFAULT 'updated',
  snapshot    JSONB NOT NULL,
  changed_by  TEXT NOT NULL DEFAULT '',
  changed_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_asset_metadata_history_host ON asset_metadata_history(host_uuid, changed_at DESC);
`},
	{59, "Tenant posture snapshots for trend and delta analytics", `
CREATE TABLE IF NOT EXISTS posture_snapshots (
  snapshot_id          BIGSERIAL PRIMARY KEY,
  tenant_id            TEXT NOT NULL DEFAULT 'default',
  captured_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
  assets               INTEGER NOT NULL DEFAULT 0,
  components           INTEGER NOT NULL DEFAULT 0,
  findings             INTEGER NOT NULL DEFAULT 0,
  critical_findings    INTEGER NOT NULL DEFAULT 0,
  high_findings        INTEGER NOT NULL DEFAULT 0,
  medium_findings      INTEGER NOT NULL DEFAULT 0,
  low_findings         INTEGER NOT NULL DEFAULT 0,
  open_migrations      INTEGER NOT NULL DEFAULT 0,
  stalled_agents       INTEGER NOT NULL DEFAULT 0,
  readiness_score      INTEGER NOT NULL DEFAULT 0,
  readiness_breakdown  JSONB NOT NULL DEFAULT '{}'::jsonb,
  algorithm_histogram  JSONB NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX IF NOT EXISTS idx_posture_snapshots_tenant_time ON posture_snapshots(tenant_id, captured_at DESC);
`},
	{60, "Tenant legal hold flags blocking retention purge and DSAR deletion", `
ALTER TABLE tenant_settings ADD COLUMN IF NOT EXISTS legal_hold BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE tenant_settings ADD COLUMN IF NOT EXISTS legal_hold_reason TEXT NOT NULL DEFAULT '';
`},
	{61, "Async tenant export jobs with downloadable artifacts", `
CREATE TABLE IF NOT EXISTS export_jobs (
  job_id       TEXT PRIMARY KEY,
  tenant_id    TEXT NOT NULL DEFAULT 'default',
  format       TEXT NOT NULL,
  requested_by TEXT NOT NULL DEFAULT '',
  status       TEXT NOT NULL DEFAULT 'pending',
  filename     TEXT NOT NULL DEFAULT '',
  content_type TEXT NOT NULL DEFAULT '',
  body         BYTEA,
  error        TEXT NOT NULL DEFAULT '',
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  started_at   TIMESTAMPTZ,
  completed_at TIMESTAMPTZ,
  expires_at   TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_export_jobs_tenant_created ON export_jobs(tenant_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_export_jobs_status ON export_jobs(status, created_at);
`},
	{62, "Agent update policy maintenance windows (UTC HH:MM start/end)", `
ALTER TABLE agent_update_policies ADD COLUMN IF NOT EXISTS maintenance_start TEXT NOT NULL DEFAULT '';
ALTER TABLE agent_update_policies ADD COLUMN IF NOT EXISTS maintenance_end TEXT NOT NULL DEFAULT '';
`},
	{63, "Durable tenant LLM analysis batches with cancel, retry and TTL", `
CREATE TABLE IF NOT EXISTS llm_batches (
  batch_id         TEXT PRIMARY KEY,
  tenant_id        TEXT NOT NULL DEFAULT 'default',
  created_by       TEXT NOT NULL DEFAULT '',
  job_type         TEXT NOT NULL DEFAULT '',
  skipped          INT NOT NULL DEFAULT 0,
  cancel_requested BOOLEAN NOT NULL DEFAULT false,
  created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  cancelled_at     TIMESTAMPTZ,
  expires_at       TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_llm_batches_tenant_created ON llm_batches(tenant_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_llm_batches_expires ON llm_batches(expires_at);
CREATE TABLE IF NOT EXISTS llm_batch_items (
  batch_id     TEXT NOT NULL REFERENCES llm_batches(batch_id) ON DELETE CASCADE,
  finding_id   TEXT NOT NULL,
  job_id       TEXT NOT NULL DEFAULT '',
  status       TEXT NOT NULL DEFAULT 'queued',
  attempts     INT NOT NULL DEFAULT 0,
  error        TEXT NOT NULL DEFAULT '',
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  started_at   TIMESTAMPTZ,
  completed_at TIMESTAMPTZ,
  PRIMARY KEY (batch_id, finding_id)
);
CREATE INDEX IF NOT EXISTS idx_llm_batch_items_status ON llm_batch_items(status, created_at);
`},
	{64, "Durable signed webhook deliveries with retry/backoff and DLQ", `
CREATE TABLE IF NOT EXISTS webhook_deliveries (
  delivery_id       TEXT PRIMARY KEY,
  webhook_id        TEXT NOT NULL,
  tenant_id         TEXT NOT NULL DEFAULT 'default',
  event_type        TEXT NOT NULL DEFAULT '',
  event_id          TEXT NOT NULL DEFAULT '',
  payload           JSONB NOT NULL DEFAULT '{}'::jsonb,
  status            TEXT NOT NULL DEFAULT 'pending',
  attempts          INT NOT NULL DEFAULT 0,
  last_http_status  INT NOT NULL DEFAULT 0,
  last_error        TEXT NOT NULL DEFAULT '',
  next_attempt_at   TIMESTAMPTZ,
  delivered_at      TIMESTAMPTZ,
  created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_due ON webhook_deliveries(status, next_attempt_at, created_at);
CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_tenant ON webhook_deliveries(tenant_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_webhook ON webhook_deliveries(webhook_id, created_at DESC);
`},
	{65, "Tenant policy revision history snapshots", `
CREATE TABLE IF NOT EXISTS tenant_policy_revisions (
  revision_id  BIGSERIAL PRIMARY KEY,
  tenant_id    TEXT NOT NULL,
  version      TEXT NOT NULL,
  action       TEXT NOT NULL DEFAULT 'update',
  profile_json TEXT NOT NULL,
  changed_by   TEXT NOT NULL DEFAULT '',
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_tenant_policy_revisions_tenant_version
  ON tenant_policy_revisions(tenant_id, version, revision_id DESC);
INSERT INTO tenant_policy_revisions (tenant_id, version, action, profile_json, changed_by, created_at)
SELECT tp.tenant_id, tp.version, 'baseline', tp.profile_json, tp.updated_by, tp.updated_at
FROM tenant_policy_profiles tp
WHERE NOT EXISTS (
  SELECT 1 FROM tenant_policy_revisions r
  WHERE r.tenant_id = tp.tenant_id AND r.version = tp.version
);
`},
	{66, "Trigram indexes for tenant-scoped global search", `
CREATE EXTENSION IF NOT EXISTS pg_trgm;
CREATE INDEX IF NOT EXISTS idx_assets_hostname_trgm ON assets USING gin (hostname gin_trgm_ops);
CREATE INDEX IF NOT EXISTS idx_assets_host_uuid_trgm ON assets USING gin (host_uuid gin_trgm_ops);
CREATE INDEX IF NOT EXISTS idx_assets_observed_ip_trgm ON assets USING gin (observed_ip gin_trgm_ops);
CREATE INDEX IF NOT EXISTS idx_assets_dns_name_trgm ON assets USING gin (dns_name gin_trgm_ops);
CREATE INDEX IF NOT EXISTS idx_asset_metadata_owner_trgm ON asset_metadata USING gin (owner gin_trgm_ops);
CREATE INDEX IF NOT EXISTS idx_asset_metadata_service_trgm ON asset_metadata USING gin (business_service gin_trgm_ops);
CREATE INDEX IF NOT EXISTS idx_findings_title_trgm ON crypto_findings USING gin (title gin_trgm_ops);
CREATE INDEX IF NOT EXISTS idx_findings_description_trgm ON crypto_findings USING gin (description gin_trgm_ops);
CREATE INDEX IF NOT EXISTS idx_findings_algorithm_trgm ON crypto_findings USING gin (algorithm gin_trgm_ops);
CREATE INDEX IF NOT EXISTS idx_findings_rule_trgm ON crypto_findings USING gin (policy_rule_id gin_trgm_ops);
CREATE INDEX IF NOT EXISTS idx_components_name_trgm ON scan_components USING gin (name gin_trgm_ops);
CREATE INDEX IF NOT EXISTS idx_components_bom_ref_trgm ON scan_components USING gin (bom_ref gin_trgm_ops);
CREATE INDEX IF NOT EXISTS idx_components_file_path_trgm ON scan_components USING gin (file_path gin_trgm_ops);
CREATE INDEX IF NOT EXISTS idx_tls_certs_subject_trgm ON tls_certificates USING gin (subject gin_trgm_ops);
CREATE INDEX IF NOT EXISTS idx_tls_certs_issuer_trgm ON tls_certificates USING gin (issuer gin_trgm_ops);
CREATE INDEX IF NOT EXISTS idx_tls_certs_target_trgm ON tls_certificates USING gin (target gin_trgm_ops);
`},
	{67, "Tenant-scoped LLM provider configuration with encrypted API key", `
CREATE TABLE IF NOT EXISTS tenant_llm_configs (
  tenant_id                TEXT PRIMARY KEY,
  enabled                  BOOLEAN NOT NULL DEFAULT false,
  capability_mode          TEXT NOT NULL DEFAULT 'disabled',
  base_url                 TEXT NOT NULL DEFAULT '',
  api_key_ciphertext       TEXT NOT NULL DEFAULT '',
  model_analysis           TEXT NOT NULL DEFAULT '',
  model_remediation        TEXT NOT NULL DEFAULT '',
  max_requests_per_minute  INTEGER NOT NULL DEFAULT 0,
  max_tokens_per_request   INTEGER NOT NULL DEFAULT 0,
  timeout_seconds          INTEGER NOT NULL DEFAULT 30,
  updated_by               TEXT NOT NULL DEFAULT '',
  updated_at               TIMESTAMPTZ NOT NULL DEFAULT now()
);
`},
	{68, "Tenant-scoped scheduled reports delivered by signed webhook", `
CREATE TABLE IF NOT EXISTS report_schedules (
  schedule_id     UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id       TEXT NOT NULL DEFAULT 'default',
  name            TEXT NOT NULL,
  format          TEXT NOT NULL DEFAULT 'json',
  interval_hours  INTEGER NOT NULL DEFAULT 24,
  webhook_url     TEXT NOT NULL,
  secret_token    TEXT NOT NULL DEFAULT '',
  enabled         BOOLEAN NOT NULL DEFAULT true,
  next_run_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_run_at     TIMESTAMPTZ,
  last_status     TEXT NOT NULL DEFAULT '',
  last_error      TEXT NOT NULL DEFAULT '',
  created_by      TEXT NOT NULL DEFAULT '',
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_report_schedules_tenant
  ON report_schedules(tenant_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_report_schedules_due
  ON report_schedules(enabled, next_run_at);
`},
	{69, "Tenant LLM daily token quotas (tenant and per-user)", `
ALTER TABLE tenant_llm_configs ADD COLUMN IF NOT EXISTS max_tokens_per_day INTEGER NOT NULL DEFAULT 0;
ALTER TABLE tenant_llm_configs ADD COLUMN IF NOT EXISTS max_tokens_per_user_per_day INTEGER NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS idx_llm_provenance_created ON llm_provenance(created_at DESC);
`},
	{70, "Retention purge index for LLM analysis jobs", `
CREATE INDEX IF NOT EXISTS idx_llm_analysis_jobs_created ON llm_analysis_jobs(created_at);
`},
	{71, "Per-tenant feature flags", `
CREATE TABLE IF NOT EXISTS tenant_feature_flags (
  tenant_id  TEXT PRIMARY KEY,
  flags      JSONB NOT NULL DEFAULT '{}'::jsonb,
  updated_by TEXT NOT NULL DEFAULT '',
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
`},
	{72, "Tenant data region and LLM evidence-processing consent", `
ALTER TABLE tenant_settings ADD COLUMN IF NOT EXISTS data_region TEXT NOT NULL DEFAULT '';
ALTER TABLE tenant_settings ADD COLUMN IF NOT EXISTS consent_llm_processing BOOLEAN NOT NULL DEFAULT true;
`},
	{73, "Tenant consent for binary analysis and process-memory scraping", `
ALTER TABLE tenant_settings ADD COLUMN IF NOT EXISTS consent_binary_analysis BOOLEAN NOT NULL DEFAULT true;
ALTER TABLE tenant_settings ADD COLUMN IF NOT EXISTS consent_memory_scraping BOOLEAN NOT NULL DEFAULT true;
`},
	{74, "Tenant LLM provider region for data residency enforcement", `
ALTER TABLE tenant_llm_configs ADD COLUMN IF NOT EXISTS provider_region TEXT NOT NULL DEFAULT '';
`},
	{75, "Tenant-shared saved findings views", `
CREATE TABLE IF NOT EXISTS finding_saved_views (
  view_id        TEXT PRIMARY KEY,
  tenant_id      TEXT NOT NULL DEFAULT 'default',
  name           TEXT NOT NULL,
  search         TEXT NOT NULL DEFAULT '',
  sla_only       BOOLEAN NOT NULL DEFAULT false,
  min_confidence DOUBLE PRECISION NOT NULL DEFAULT 0,
  sort_col       TEXT NOT NULL DEFAULT '',
  sort_dir       TEXT NOT NULL DEFAULT '',
  updated_by     TEXT NOT NULL DEFAULT '',
  created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, name)
);
CREATE INDEX IF NOT EXISTS idx_finding_saved_views_tenant
  ON finding_saved_views(tenant_id, name);
`},
	{76, "Tenant-scoped finding baselines with expiry and revocation", `
CREATE TABLE IF NOT EXISTS finding_baselines (
  baseline_id    TEXT PRIMARY KEY,
  tenant_id      TEXT NOT NULL DEFAULT 'default',
  fingerprint    TEXT NOT NULL,
  asset_ref      TEXT NOT NULL,
  policy_rule_id TEXT NOT NULL,
  algorithm      TEXT NOT NULL,
  reason         TEXT NOT NULL,
  expires_at     TIMESTAMPTZ,
  created_by     TEXT NOT NULL DEFAULT '',
  created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  revoked_at     TIMESTAMPTZ,
  revoked_by     TEXT NOT NULL DEFAULT '',
  UNIQUE (tenant_id, asset_ref, policy_rule_id, algorithm)
);
CREATE INDEX IF NOT EXISTS idx_finding_baselines_tenant
  ON finding_baselines(tenant_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_finding_baselines_lookup
  ON finding_baselines(tenant_id, asset_ref, policy_rule_id, algorithm)
  WHERE revoked_at IS NULL;
`},
	{77, "Tenant LLM token prices and daily USD cost budget", `
ALTER TABLE tenant_llm_configs ADD COLUMN IF NOT EXISTS input_cost_per_million_usd DOUBLE PRECISION NOT NULL DEFAULT 0;
ALTER TABLE tenant_llm_configs ADD COLUMN IF NOT EXISTS output_cost_per_million_usd DOUBLE PRECISION NOT NULL DEFAULT 0;
ALTER TABLE tenant_llm_configs ADD COLUMN IF NOT EXISTS max_cost_usd_per_day DOUBLE PRECISION NOT NULL DEFAULT 0;
`},
	{78, "Tenant policy change proposals with maker-checker approval", `
CREATE TABLE IF NOT EXISTS tenant_policy_proposals (
  proposal_id    TEXT PRIMARY KEY DEFAULT gen_random_uuid()::text,
  tenant_id      TEXT NOT NULL DEFAULT 'default',
  version        TEXT NOT NULL,
  action         TEXT NOT NULL DEFAULT 'update',
  profile_json   TEXT NOT NULL,
  note           TEXT NOT NULL DEFAULT '',
  status         TEXT NOT NULL DEFAULT 'pending',
  requested_by   TEXT NOT NULL,
  requested_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  decided_by     TEXT NOT NULL DEFAULT '',
  decided_at     TIMESTAMPTZ,
  decision_note  TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_policy_proposals_tenant_version
  ON tenant_policy_proposals(tenant_id, version, status, requested_at DESC);
`},
	{79, "Scheduled tenant policy activation", `
ALTER TABLE tenant_policy_state ADD COLUMN IF NOT EXISTS scheduled_version TEXT NOT NULL DEFAULT '';
ALTER TABLE tenant_policy_state ADD COLUMN IF NOT EXISTS scheduled_effective_at TIMESTAMPTZ;
ALTER TABLE tenant_policy_state ADD COLUMN IF NOT EXISTS scheduled_updated_by TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS idx_policy_state_scheduled_due
  ON tenant_policy_state(scheduled_effective_at)
  WHERE scheduled_effective_at IS NOT NULL;
`},
	{80, "Tenant mitigation windows for analytics annotations", `
CREATE TABLE IF NOT EXISTS mitigation_windows (
  window_id   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id   TEXT NOT NULL DEFAULT 'default',
  label       TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  starts_at   TIMESTAMPTZ NOT NULL,
  ends_at     TIMESTAMPTZ NOT NULL,
  created_by  TEXT NOT NULL DEFAULT '',
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  CHECK (ends_at > starts_at)
);
CREATE INDEX IF NOT EXISTS idx_mitigation_windows_tenant
  ON mitigation_windows(tenant_id, starts_at DESC);
`},
	{81, "Tenant risk register entries", `
CREATE TABLE IF NOT EXISTS risk_register_entries (
  entry_id      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id     TEXT NOT NULL DEFAULT 'default',
  title         TEXT NOT NULL,
  description   TEXT NOT NULL DEFAULT '',
  category      TEXT NOT NULL DEFAULT '',
  owner         TEXT NOT NULL DEFAULT '',
  status        TEXT NOT NULL DEFAULT 'open',
  likelihood    SMALLINT NOT NULL,
  impact        SMALLINT NOT NULL,
  score         SMALLINT NOT NULL,
  treatment     TEXT NOT NULL DEFAULT '',
  asset_ref     TEXT NOT NULL DEFAULT '',
  finding_id    TEXT NOT NULL DEFAULT '',
  review_due_at TIMESTAMPTZ,
  created_by    TEXT NOT NULL DEFAULT '',
  updated_by    TEXT NOT NULL DEFAULT '',
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  CHECK (likelihood BETWEEN 1 AND 5),
  CHECK (impact BETWEEN 1 AND 5),
  CHECK (score = likelihood * impact),
  CHECK (status IN ('open','in_progress','accepted','mitigated','closed'))
);
CREATE INDEX IF NOT EXISTS idx_risk_register_tenant
  ON risk_register_entries(tenant_id, score DESC, updated_at DESC);
`},
	{82, "Tenant custom saved dashboards", `
CREATE TABLE IF NOT EXISTS custom_dashboards (
  dashboard_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id    TEXT NOT NULL DEFAULT 'default',
  name         TEXT NOT NULL,
  description  TEXT NOT NULL DEFAULT '',
  widgets      JSONB NOT NULL DEFAULT '[]'::jsonb,
  created_by   TEXT NOT NULL DEFAULT '',
  updated_by   TEXT NOT NULL DEFAULT '',
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, name)
);
CREATE INDEX IF NOT EXISTS idx_custom_dashboards_tenant
  ON custom_dashboards(tenant_id, updated_at DESC);
`},
	{83, "Tenant SOC cases with queue, priority, SLA due and linked findings", `
CREATE TABLE IF NOT EXISTS soc_cases (
  case_id     UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id   TEXT NOT NULL DEFAULT 'default',
  title       TEXT NOT NULL,
  summary     TEXT NOT NULL DEFAULT '',
  status      TEXT NOT NULL DEFAULT 'new',
  priority    TEXT NOT NULL DEFAULT 'medium',
  queue       TEXT NOT NULL DEFAULT 'triage',
  assignee    TEXT NOT NULL DEFAULT '',
  due_at      TIMESTAMPTZ,
  finding_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
  created_by  TEXT NOT NULL DEFAULT '',
  updated_by  TEXT NOT NULL DEFAULT '',
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  CHECK (status IN ('new','triaged','in_progress','pending_approval','resolved','closed')),
  CHECK (priority IN ('low','medium','high','critical'))
);
CREATE INDEX IF NOT EXISTS idx_soc_cases_tenant
  ON soc_cases(tenant_id, status, priority, due_at);
`},
	{84, "SOC case SLA escalation tracking", `
ALTER TABLE soc_cases ADD COLUMN IF NOT EXISTS escalated_at TIMESTAMPTZ;
ALTER TABLE soc_cases ADD COLUMN IF NOT EXISTS escalation_count INTEGER NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS idx_soc_cases_sla_escalation
  ON soc_cases(due_at)
  WHERE status NOT IN ('resolved','closed') AND due_at IS NOT NULL;
`},
	{85, "Tenant department and business-unit hierarchy", `
CREATE TABLE IF NOT EXISTS departments (
  department_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id     TEXT NOT NULL DEFAULT 'default',
  parent_id     UUID REFERENCES departments(department_id),
  code          TEXT NOT NULL,
  name          TEXT NOT NULL,
  description   TEXT NOT NULL DEFAULT '',
  manager       TEXT NOT NULL DEFAULT '',
  cost_center   TEXT NOT NULL DEFAULT '',
  created_by    TEXT NOT NULL DEFAULT '',
  updated_by    TEXT NOT NULL DEFAULT '',
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, code)
);
CREATE INDEX IF NOT EXISTS idx_departments_tenant_parent
  ON departments(tenant_id, parent_id, name);
`},
	{86, "Asset metadata department assignment and rollups", `
ALTER TABLE asset_metadata ADD COLUMN IF NOT EXISTS department_id UUID REFERENCES departments(department_id);
CREATE INDEX IF NOT EXISTS idx_asset_metadata_department
  ON asset_metadata(department_id);
`},
	{87, "SOC case approval workflow fields", `
ALTER TABLE soc_cases ADD COLUMN IF NOT EXISTS approval_decision TEXT NOT NULL DEFAULT '';
ALTER TABLE soc_cases ADD COLUMN IF NOT EXISTS approval_by TEXT NOT NULL DEFAULT '';
ALTER TABLE soc_cases ADD COLUMN IF NOT EXISTS approval_at TIMESTAMPTZ;
ALTER TABLE soc_cases ADD COLUMN IF NOT EXISTS approval_note TEXT NOT NULL DEFAULT '';
`},
	{88, "Multi-tenant user memberships for tenant switching", `
CREATE TABLE IF NOT EXISTS tenant_memberships (
  username   TEXT NOT NULL REFERENCES local_users(username) ON DELETE CASCADE,
  tenant_id  TEXT NOT NULL,
  role       TEXT NOT NULL CHECK (role IN ('viewer','operator','admin')),
  created_by TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (username, tenant_id)
);
CREATE INDEX IF NOT EXISTS idx_tenant_memberships_tenant
  ON tenant_memberships(tenant_id, username);
`},
	{89, "SOC case duplicate merge tracking", `
ALTER TABLE soc_cases ADD COLUMN IF NOT EXISTS merged_into_case_id UUID REFERENCES soc_cases(case_id) ON DELETE SET NULL;
ALTER TABLE soc_cases ADD COLUMN IF NOT EXISTS merged_at TIMESTAMPTZ;
CREATE INDEX IF NOT EXISTS idx_soc_cases_merged_into
  ON soc_cases(merged_into_case_id)
  WHERE merged_into_case_id IS NOT NULL;
`},
	{90, "SOC case evidence notes and links", `
CREATE TABLE IF NOT EXISTS case_evidence (
  evidence_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id   TEXT NOT NULL DEFAULT 'default',
  case_id     UUID NOT NULL REFERENCES soc_cases(case_id) ON DELETE CASCADE,
  kind        TEXT NOT NULL CHECK (kind IN ('note','link')),
  label       TEXT NOT NULL DEFAULT '',
  content     TEXT NOT NULL,
  created_by  TEXT NOT NULL DEFAULT '',
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_case_evidence_case
  ON case_evidence(tenant_id, case_id, created_at);
`},
	{91, "Tenant permission groups for scoped RBAC", `
CREATE TABLE IF NOT EXISTS permission_groups (
  group_id     UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id    TEXT NOT NULL DEFAULT 'default',
  name         TEXT NOT NULL,
  description  TEXT NOT NULL DEFAULT '',
  permissions  TEXT[] NOT NULL DEFAULT '{}',
  created_by   TEXT NOT NULL DEFAULT '',
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, name)
);
ALTER TABLE local_users
  ADD COLUMN IF NOT EXISTS permission_group_id UUID REFERENCES permission_groups(group_id) ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS idx_local_users_permission_group
  ON local_users(permission_group_id)
  WHERE permission_group_id IS NOT NULL;
`},
	{92, "Break-glass emergency accounts", `
CREATE TABLE IF NOT EXISTS break_glass_accounts (
  username    TEXT PRIMARY KEY REFERENCES local_users(username) ON DELETE CASCADE,
  tenant_id   TEXT NOT NULL DEFAULT 'default',
  reason      TEXT NOT NULL,
  created_by  TEXT NOT NULL DEFAULT '',
  expires_at  TIMESTAMPTZ NOT NULL,
  revoked_at  TIMESTAMPTZ,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_break_glass_accounts_tenant
  ON break_glass_accounts(tenant_id, created_at DESC);
`},
	{93, "API token permission-group scoping", `
ALTER TABLE api_tokens
  ADD COLUMN IF NOT EXISTS permission_group_id UUID REFERENCES permission_groups(group_id) ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS idx_api_tokens_permission_group
  ON api_tokens(permission_group_id)
  WHERE permission_group_id IS NOT NULL;
`},
	{94, "Tenant policy Git repository sync configuration", `
CREATE TABLE IF NOT EXISTS tenant_policy_git_configs (
  tenant_id        TEXT PRIMARY KEY,
  provider         TEXT NOT NULL CHECK (provider IN ('github','gitlab')),
  base_url         TEXT NOT NULL DEFAULT '',
  repository       TEXT NOT NULL,
  branch           TEXT NOT NULL DEFAULT 'main',
  path             TEXT NOT NULL,
  token_ciphertext TEXT NOT NULL DEFAULT '',
  updated_by       TEXT NOT NULL DEFAULT '',
  updated_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_synced_at   TIMESTAMPTZ,
  last_sync_status TEXT NOT NULL DEFAULT '',
  last_sync_error  TEXT NOT NULL DEFAULT '',
  last_commit_sha  TEXT NOT NULL DEFAULT '',
  last_proposal_id TEXT NOT NULL DEFAULT ''
);
`},
	{95, "Tenant CMDB inventory sync configuration", `
CREATE TABLE IF NOT EXISTS tenant_cmdb_configs (
  tenant_id           TEXT PRIMARY KEY,
  provider            TEXT NOT NULL CHECK (provider IN ('servicenow','device42')),
  base_url            TEXT NOT NULL,
  resource            TEXT NOT NULL,
  query               TEXT NOT NULL DEFAULT '',
  username            TEXT NOT NULL DEFAULT '',
  password_ciphertext TEXT NOT NULL DEFAULT '',
  field_mapping       TEXT NOT NULL DEFAULT '',
  updated_by          TEXT NOT NULL DEFAULT '',
  updated_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_synced_at      TIMESTAMPTZ,
  last_sync_status    TEXT NOT NULL DEFAULT '',
  last_sync_error     TEXT NOT NULL DEFAULT '',
  last_matched        INTEGER NOT NULL DEFAULT 0,
  last_updated        INTEGER NOT NULL DEFAULT 0,
  last_unmatched      INTEGER NOT NULL DEFAULT 0,
  last_skipped        INTEGER NOT NULL DEFAULT 0
);
`},
	{96, "Tenant external PKI issuance configuration", `
CREATE TABLE IF NOT EXISTS tenant_pki_configs (
  tenant_id               TEXT PRIMARY KEY,
  provider                TEXT NOT NULL CHECK (provider IN ('vault')),
  base_url                TEXT NOT NULL,
  mount                   TEXT NOT NULL DEFAULT 'pki',
  role                    TEXT NOT NULL,
  token_ciphertext        TEXT NOT NULL DEFAULT '',
  namespace               TEXT NOT NULL DEFAULT '',
  updated_by              TEXT NOT NULL DEFAULT '',
  updated_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_issued_at          TIMESTAMPTZ,
  last_issued_serial      TEXT NOT NULL DEFAULT '',
  last_issued_common_name TEXT NOT NULL DEFAULT '',
  last_issue_status       TEXT NOT NULL DEFAULT '',
  last_issue_error        TEXT NOT NULL DEFAULT ''
);
`},
	{97, "SOC case ITSM ticket links and sync state", `
CREATE TABLE IF NOT EXISTS case_ticket_links (
  link_id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id                TEXT NOT NULL DEFAULT 'default',
  case_id                  UUID NOT NULL REFERENCES soc_cases(case_id) ON DELETE CASCADE,
  provider                 TEXT NOT NULL CHECK (provider IN ('jira','servicenow')),
  route_id                 TEXT NOT NULL,
  external_key             TEXT NOT NULL,
  external_url             TEXT NOT NULL DEFAULT '',
  external_status          TEXT NOT NULL DEFAULT '',
  external_status_category TEXT NOT NULL DEFAULT '',
  last_sync_error          TEXT NOT NULL DEFAULT '',
  last_synced_at           TIMESTAMPTZ,
  created_by               TEXT NOT NULL DEFAULT '',
  created_at               TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at               TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, case_id, provider, external_key)
);
CREATE INDEX IF NOT EXISTS idx_case_ticket_links_case
  ON case_ticket_links(tenant_id, case_id, created_at);
`},
	{98, "Vault PKI certificate inventory sync", `
ALTER TABLE tenant_pki_configs
  ADD COLUMN IF NOT EXISTS last_inventory_synced_at TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS last_inventory_status TEXT NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS last_inventory_error TEXT NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS last_inventory_count INTEGER NOT NULL DEFAULT 0;
CREATE TABLE IF NOT EXISTS tenant_pki_certificates (
  tenant_id        TEXT NOT NULL,
  provider         TEXT NOT NULL DEFAULT 'vault',
  serial_number    TEXT NOT NULL,
  common_name      TEXT NOT NULL DEFAULT '',
  subject          TEXT NOT NULL DEFAULT '',
  issuer           TEXT NOT NULL DEFAULT '',
  not_before       TIMESTAMPTZ,
  not_after        TIMESTAMPTZ,
  revoked_at       TIMESTAMPTZ,
  certificate_pem  TEXT NOT NULL DEFAULT '',
  synced_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, provider, serial_number)
);
CREATE INDEX IF NOT EXISTS idx_tenant_pki_certificates_expiry
  ON tenant_pki_certificates(tenant_id, not_after);
`},
	{99, "Policy Git commit status write-back configuration", `
ALTER TABLE tenant_policy_git_configs
  ADD COLUMN IF NOT EXISTS write_back_status BOOLEAN NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS status_context TEXT NOT NULL DEFAULT 'janus/policy-sync',
  ADD COLUMN IF NOT EXISTS last_writeback_at TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS last_writeback_state TEXT NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS last_writeback_context TEXT NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS last_writeback_sha TEXT NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS last_writeback_error TEXT NOT NULL DEFAULT '';
`},
	{100, "External KMS key inventory configuration and cache", `
CREATE TABLE IF NOT EXISTS tenant_kms_configs (
  tenant_id                   TEXT PRIMARY KEY,
  provider                    TEXT NOT NULL CHECK (provider IN ('aws_kms')),
  base_url                    TEXT NOT NULL DEFAULT '',
  region                      TEXT NOT NULL,
  access_key_id               TEXT NOT NULL,
  secret_ciphertext           TEXT NOT NULL DEFAULT '',
  session_token_ciphertext    TEXT NOT NULL DEFAULT '',
  updated_by                  TEXT NOT NULL DEFAULT '',
  updated_at                  TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_sync_at                TIMESTAMPTZ,
  last_sync_status            TEXT NOT NULL DEFAULT '',
  last_sync_error             TEXT NOT NULL DEFAULT '',
  last_sync_count             INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS tenant_kms_keys (
  tenant_id        TEXT NOT NULL,
  provider         TEXT NOT NULL DEFAULT 'aws_kms',
  key_id           TEXT NOT NULL,
  arn              TEXT NOT NULL DEFAULT '',
  account_id       TEXT NOT NULL DEFAULT '',
  description      TEXT NOT NULL DEFAULT '',
  key_manager      TEXT NOT NULL DEFAULT '',
  key_state        TEXT NOT NULL DEFAULT '',
  key_spec         TEXT NOT NULL DEFAULT '',
  key_usage        TEXT NOT NULL DEFAULT '',
  origin           TEXT NOT NULL DEFAULT '',
  enabled          BOOLEAN NOT NULL DEFAULT false,
  multi_region     BOOLEAN NOT NULL DEFAULT false,
  creation_date    TIMESTAMPTZ,
  deletion_date    TIMESTAMPTZ,
  synced_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, provider, key_id)
);
CREATE INDEX IF NOT EXISTS idx_tenant_kms_keys_state
  ON tenant_kms_keys(tenant_id, key_state);
`},
	{101, "Vault Transit KMS key inventory provider and key versions", `
ALTER TABLE tenant_kms_configs
  DROP CONSTRAINT IF EXISTS tenant_kms_configs_provider_check;
ALTER TABLE tenant_kms_configs
  ADD CONSTRAINT tenant_kms_configs_provider_check CHECK (provider IN ('aws_kms', 'vault_transit'));
ALTER TABLE tenant_kms_configs
  ADD COLUMN IF NOT EXISTS mount TEXT NOT NULL DEFAULT 'transit',
  ADD COLUMN IF NOT EXISTS namespace TEXT NOT NULL DEFAULT '';
ALTER TABLE tenant_kms_configs
  ALTER COLUMN region SET DEFAULT '',
  ALTER COLUMN access_key_id SET DEFAULT '';
ALTER TABLE tenant_kms_keys
  ADD COLUMN IF NOT EXISTS latest_version INTEGER NOT NULL DEFAULT 0;
`},
	{102, "Venafi certificate inventory provider for tenant PKI configs", `
ALTER TABLE tenant_pki_configs
  DROP CONSTRAINT IF EXISTS tenant_pki_configs_provider_check;
ALTER TABLE tenant_pki_configs
  ADD CONSTRAINT tenant_pki_configs_provider_check CHECK (provider IN ('vault', 'venafi'));
ALTER TABLE tenant_pki_configs
  ALTER COLUMN role SET DEFAULT '';
`},
	{103, "Keyfactor certificate inventory provider and username", `
ALTER TABLE tenant_pki_configs
  DROP CONSTRAINT IF EXISTS tenant_pki_configs_provider_check;
ALTER TABLE tenant_pki_configs
  ADD CONSTRAINT tenant_pki_configs_provider_check CHECK (provider IN ('vault', 'venafi', 'keyfactor'));
ALTER TABLE tenant_pki_configs
  ADD COLUMN IF NOT EXISTS username TEXT NOT NULL DEFAULT '';
`},
	{104, "Department-scoped permission groups and scoped asset queries", `
ALTER TABLE permission_groups
  ADD COLUMN IF NOT EXISTS department_id UUID REFERENCES departments(department_id) ON DELETE RESTRICT;
CREATE INDEX IF NOT EXISTS idx_permission_groups_department
  ON permission_groups(department_id)
  WHERE department_id IS NOT NULL;
`},
	{105, "Tenant SOC case SLA policies", `
CREATE TABLE IF NOT EXISTS case_sla_policies (
  tenant_id                  TEXT NOT NULL DEFAULT 'default',
  priority                   TEXT NOT NULL CHECK (priority IN ('low','medium','high','critical')),
  resolution_hours           INTEGER NOT NULL CHECK (resolution_hours BETWEEN 1 AND 720),
  escalation_cooldown_minutes INTEGER NOT NULL CHECK (escalation_cooldown_minutes BETWEEN 5 AND 1440),
  updated_by                 TEXT NOT NULL DEFAULT '',
  updated_at                 TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, priority)
);
`},
	{106, "Tenant LDAP/Active Directory directory connector", `
CREATE TABLE IF NOT EXISTS tenant_ldap_configs (
  tenant_id                  TEXT PRIMARY KEY,
  enabled                    BOOLEAN NOT NULL DEFAULT false,
  url                        TEXT NOT NULL DEFAULT '',
  start_tls                  BOOLEAN NOT NULL DEFAULT false,
  bind_dn                    TEXT NOT NULL DEFAULT '',
  bind_password_ciphertext   TEXT NOT NULL DEFAULT '',
  base_dn                    TEXT NOT NULL DEFAULT '',
  user_filter                TEXT NOT NULL DEFAULT '(|(uid={username})(sAMAccountName={username})(mail={username}))',
  username_attribute         TEXT NOT NULL DEFAULT 'uid',
  email_attribute            TEXT NOT NULL DEFAULT 'mail',
  display_name_attribute     TEXT NOT NULL DEFAULT 'cn',
  group_attribute            TEXT NOT NULL DEFAULT 'memberOf',
  default_role               TEXT NOT NULL DEFAULT 'viewer',
  group_role_mappings        JSONB NOT NULL DEFAULT '{}'::jsonb,
  updated_by                 TEXT NOT NULL DEFAULT '',
  updated_at                 TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_sync_at               TIMESTAMPTZ,
  last_sync_status           TEXT NOT NULL DEFAULT '',
  last_sync_error            TEXT NOT NULL DEFAULT '',
  last_sync_created          INTEGER NOT NULL DEFAULT 0,
  last_sync_updated          INTEGER NOT NULL DEFAULT 0,
  last_sync_disabled         INTEGER NOT NULL DEFAULT 0,
  last_sync_skipped          INTEGER NOT NULL DEFAULT 0,
  last_sync_seen             INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS ldap_user_profiles (
  username      TEXT PRIMARY KEY REFERENCES local_users(username) ON DELETE CASCADE,
  tenant_id     TEXT NOT NULL DEFAULT 'default',
  directory_dn  TEXT NOT NULL DEFAULT '',
  email         TEXT NOT NULL DEFAULT '',
  display_name  TEXT NOT NULL DEFAULT '',
  groups        JSONB NOT NULL DEFAULT '[]'::jsonb,
  updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_ldap_user_profiles_tenant
  ON ldap_user_profiles(tenant_id);
`},
	{107, "Tenant SAML 2.0 SSO configuration and identities", `
CREATE TABLE IF NOT EXISTS tenant_saml_configs (
  tenant_id                   TEXT PRIMARY KEY,
  enabled                     BOOLEAN NOT NULL DEFAULT false,
  idp_entity_id               TEXT NOT NULL DEFAULT '',
  idp_sso_url                 TEXT NOT NULL DEFAULT '',
  idp_certificate_pem         TEXT NOT NULL DEFAULT '',
  sp_entity_id                TEXT NOT NULL DEFAULT '',
  acs_url                     TEXT NOT NULL DEFAULT '',
  allowed_domains             JSONB NOT NULL DEFAULT '[]'::jsonb,
  group_attribute             TEXT NOT NULL DEFAULT 'groups',
  admin_group                 TEXT NOT NULL DEFAULT '',
  operator_group              TEXT NOT NULL DEFAULT '',
  email_attribute             TEXT NOT NULL DEFAULT 'email',
  display_name_attribute      TEXT NOT NULL DEFAULT 'displayName',
  default_role                TEXT NOT NULL DEFAULT 'viewer',
  updated_by                  TEXT NOT NULL DEFAULT '',
  updated_at                  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS saml_auth_states (
  state_hash    TEXT PRIMARY KEY,
  tenant_id     TEXT NOT NULL,
  request_id    TEXT NOT NULL,
  expires_at    TIMESTAMPTZ NOT NULL,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS saml_identities (
  tenant_id     TEXT NOT NULL,
  issuer        TEXT NOT NULL,
  subject       TEXT NOT NULL,
  user_id       TEXT NOT NULL REFERENCES local_users(user_id) ON DELETE CASCADE,
  email         TEXT NOT NULL DEFAULT '',
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_login_at TIMESTAMPTZ,
  PRIMARY KEY (tenant_id, issuer, subject)
);
CREATE INDEX IF NOT EXISTS idx_saml_identities_user ON saml_identities(user_id);
`},
	{108, "SOC case approval-chain policies and approval votes", `
CREATE TABLE IF NOT EXISTS case_approval_policies (
  tenant_id          TEXT PRIMARY KEY,
  required_approvals INTEGER NOT NULL CHECK (required_approvals BETWEEN 1 AND 5),
  updated_by         TEXT NOT NULL DEFAULT '',
  updated_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS case_approvals (
  tenant_id   TEXT NOT NULL DEFAULT 'default',
  case_id     UUID NOT NULL REFERENCES soc_cases(case_id) ON DELETE CASCADE,
  approver    TEXT NOT NULL,
  decision    TEXT NOT NULL CHECK (decision IN ('approve','reject')),
  note        TEXT NOT NULL DEFAULT '',
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (case_id, approver)
);
CREATE INDEX IF NOT EXISTS idx_case_approvals_tenant
  ON case_approvals(tenant_id, case_id);
`},
	{109, "SOC case comments, mentions and watchers", `
CREATE TABLE IF NOT EXISTS case_comments (
  comment_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id  TEXT NOT NULL DEFAULT 'default',
  case_id    UUID NOT NULL REFERENCES soc_cases(case_id) ON DELETE CASCADE,
  actor      TEXT NOT NULL DEFAULT '',
  body       TEXT NOT NULL,
  mentions   JSONB NOT NULL DEFAULT '[]'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_case_comments_case
  ON case_comments(tenant_id, case_id, created_at);
CREATE TABLE IF NOT EXISTS case_watchers (
  case_id    UUID NOT NULL REFERENCES soc_cases(case_id) ON DELETE CASCADE,
  tenant_id  TEXT NOT NULL DEFAULT 'default',
  username   TEXT NOT NULL,
  created_by TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (case_id, username)
);
CREATE INDEX IF NOT EXISTS idx_case_watchers_tenant
  ON case_watchers(tenant_id, username);
`},
	{110, "SOC case queue assignment rules", `
CREATE TABLE IF NOT EXISTS case_assignment_rules (
  tenant_id  TEXT NOT NULL,
  queue      TEXT NOT NULL,
  assignees  JSONB NOT NULL DEFAULT '[]'::jsonb,
  next_index INTEGER NOT NULL DEFAULT 0,
  updated_by TEXT NOT NULL DEFAULT '',
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, queue)
);
`},
	{111, "API idempotency key cache", `
CREATE TABLE IF NOT EXISTS idempotency_keys (
  tenant_id     TEXT NOT NULL,
  key_hash      TEXT NOT NULL,
  method        TEXT NOT NULL,
  path          TEXT NOT NULL,
  request_hash  TEXT NOT NULL,
  status_code   INTEGER NOT NULL DEFAULT 0,
  response_body BYTEA,
  content_type  TEXT NOT NULL DEFAULT 'application/json',
  completed     BOOLEAN NOT NULL DEFAULT false,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at    TIMESTAMPTZ NOT NULL,
  PRIMARY KEY (tenant_id, key_hash)
);
ALTER TABLE idempotency_keys
  ALTER COLUMN key_hash TYPE TEXT,
  ALTER COLUMN request_hash TYPE TEXT;
CREATE INDEX IF NOT EXISTS idx_idempotency_keys_expires
  ON idempotency_keys(expires_at);
`},
	{112, "Scheduled report PDF and email delivery channel", `
ALTER TABLE report_schedules
  ADD COLUMN IF NOT EXISTS delivery_channel TEXT NOT NULL DEFAULT 'webhook',
  ADD COLUMN IF NOT EXISTS route_id TEXT NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS email_to TEXT NOT NULL DEFAULT '';
ALTER TABLE report_schedules ALTER COLUMN webhook_url SET DEFAULT '';
`},
	{113, "Mitigation window kinds and maintenance window enforcement", `
ALTER TABLE mitigation_windows
  ADD COLUMN IF NOT EXISTS kind TEXT NOT NULL DEFAULT 'annotation';
CREATE INDEX IF NOT EXISTS idx_mitigation_windows_tenant_kind
  ON mitigation_windows(tenant_id, kind, starts_at, ends_at);
ALTER TABLE tenant_settings
  ADD COLUMN IF NOT EXISTS enforce_maintenance_windows BOOLEAN NOT NULL DEFAULT false;
`},
	{114, "Migration command m-of-n approval policies and votes", `
CREATE TABLE IF NOT EXISTS migration_approval_policies (
  tenant_id          TEXT PRIMARY KEY,
  required_approvals INTEGER NOT NULL CHECK (required_approvals BETWEEN 1 AND 10),
  updated_by         TEXT NOT NULL DEFAULT '',
  updated_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);
ALTER TABLE migration_transactions
  ADD COLUMN IF NOT EXISTS approval_status TEXT NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS approval_required INTEGER NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS requested_by TEXT NOT NULL DEFAULT '';
CREATE TABLE IF NOT EXISTS migration_approvals (
  tenant_id   TEXT NOT NULL DEFAULT 'default',
  command_id  TEXT NOT NULL REFERENCES migration_transactions(command_id) ON DELETE CASCADE,
  approver    TEXT NOT NULL,
  decision    TEXT NOT NULL CHECK (decision IN ('approve','reject')),
  note        TEXT NOT NULL DEFAULT '',
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (command_id, approver)
);
CREATE INDEX IF NOT EXISTS idx_migration_approvals_tenant
  ON migration_approvals(tenant_id, command_id);
CREATE INDEX IF NOT EXISTS idx_migration_transactions_approval
  ON migration_transactions(approval_status, issued_at);
`},
	{115, "Tenant LLM per-user USD cost budget and air-gapped mode", `
ALTER TABLE tenant_llm_configs
  ADD COLUMN IF NOT EXISTS max_cost_usd_per_user_per_day DOUBLE PRECISION NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS air_gapped BOOLEAN NOT NULL DEFAULT false;
`},
	{116, "Per-tenant envelope data encryption keys (field-level encryption)", `
CREATE TABLE IF NOT EXISTS tenant_data_keys (
  tenant_id   TEXT NOT NULL,
  key_id      TEXT NOT NULL,
  wrapped_key TEXT NOT NULL,
  status      TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','retired')),
  created_by  TEXT NOT NULL DEFAULT '',
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  retired_at  TIMESTAMPTZ,
  PRIMARY KEY (tenant_id, key_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_tenant_data_keys_active
  ON tenant_data_keys(tenant_id) WHERE status = 'active';
`},
	{117, "Wave rollback campaigns and canary promotion/rollback state", `
ALTER TABLE wave_plans
  ADD COLUMN IF NOT EXISTS rolled_back_at TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS rolled_back_by TEXT NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS rollback_reason TEXT NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS canary_decision TEXT NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS canary_evaluated_at TIMESTAMPTZ;
`},
	{118, "ITSM change ticket linkage for migration commands", `
ALTER TABLE migration_transactions
  ADD COLUMN IF NOT EXISTS change_ticket TEXT NOT NULL DEFAULT '';
ALTER TABLE tenant_settings
  ADD COLUMN IF NOT EXISTS require_change_ticket BOOLEAN NOT NULL DEFAULT false;
`},
	{119, "Crisis response plans and prioritized remediation actions", `
CREATE TABLE IF NOT EXISTS crisis_plans (
  plan_id UUID PRIMARY KEY,
  tenant_id TEXT NOT NULL DEFAULT 'default',
  title TEXT NOT NULL,
  scenario_id TEXT NOT NULL DEFAULT '',
  severity TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  change_ticket TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  resolved_at TIMESTAMPTZ,
  schema_version TEXT NOT NULL DEFAULT 'janus-crisis-plan-v1',
  scenario JSONB NOT NULL DEFAULT '{}'::jsonb,
  summary JSONB NOT NULL DEFAULT '{}'::jsonb,
  business_services JSONB NOT NULL DEFAULT '[]'::jsonb
);
CREATE INDEX IF NOT EXISTS idx_crisis_plans_tenant
  ON crisis_plans(tenant_id, created_at DESC);
CREATE TABLE IF NOT EXISTS crisis_actions (
  action_id UUID PRIMARY KEY,
  plan_id UUID NOT NULL REFERENCES crisis_plans(plan_id) ON DELETE CASCADE,
  tenant_id TEXT NOT NULL DEFAULT 'default',
  finding_id TEXT NOT NULL DEFAULT '',
  host_uuid TEXT NOT NULL DEFAULT '',
  hostname TEXT NOT NULL DEFAULT '',
  business_service TEXT NOT NULL DEFAULT '',
  owner TEXT NOT NULL DEFAULT '',
  criticality TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  algorithm TEXT NOT NULL DEFAULT '',
  target_algorithm TEXT NOT NULL DEFAULT '',
  severity INT NOT NULL DEFAULT 0,
  asset_ref TEXT NOT NULL DEFAULT '',
  config_path TEXT NOT NULL DEFAULT '',
  service TEXT NOT NULL DEFAULT '',
  migration_profile TEXT NOT NULL DEFAULT '',
  automation TEXT NOT NULL DEFAULT 'manual',
  automation_reason TEXT NOT NULL DEFAULT '',
  suggestion_id TEXT NOT NULL DEFAULT '',
  priority_score INT NOT NULL DEFAULT 0,
  priority_rank INT NOT NULL DEFAULT 1,
  priority_level TEXT NOT NULL DEFAULT 'P3',
  priority_factors JSONB NOT NULL DEFAULT '[]'::jsonb,
  recommended_steps JSONB NOT NULL DEFAULT '[]'::jsonb,
  status TEXT NOT NULL DEFAULT 'open',
  command_id TEXT NOT NULL DEFAULT '',
  case_id TEXT NOT NULL DEFAULT '',
  last_error TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_crisis_actions_plan
  ON crisis_actions(plan_id, priority_rank ASC);
CREATE INDEX IF NOT EXISTS idx_crisis_actions_tenant
  ON crisis_actions(tenant_id, status);
`},
	{120, "Deterministic remediation recipe metadata on crisis actions", `
ALTER TABLE crisis_actions
  ADD COLUMN IF NOT EXISTS recipe_id TEXT NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS recipe_version INT NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS recipe_title TEXT NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS recipe_summary TEXT NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS recipe_payload TEXT NOT NULL DEFAULT '';
`},
	{121, "Crisis containment policy activation state on crisis plans", `
ALTER TABLE crisis_plans
  ADD COLUMN IF NOT EXISTS containment_policy_version TEXT NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS previous_policy_version TEXT NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS containment_activated_at TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS containment_activated_by TEXT NOT NULL DEFAULT '';
`},
	{122, "Crisis action verification metadata", `
ALTER TABLE crisis_actions
  ADD COLUMN IF NOT EXISTS verified_at TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS verified_by TEXT NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS verification_note TEXT NOT NULL DEFAULT '';
`},
	{123, "Tenant agent groups for fleet configuration inheritance", `
CREATE TABLE IF NOT EXISTS agent_groups (
  group_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL DEFAULT 'default',
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  priority INTEGER NOT NULL DEFAULT 100,
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  profile_id TEXT REFERENCES config_profiles(profile_id) ON DELETE SET NULL,
  match_tags TEXT[] NOT NULL DEFAULT '{}',
  match_business_services TEXT[] NOT NULL DEFAULT '{}',
  match_criticalities TEXT[] NOT NULL DEFAULT '{}',
  match_os TEXT[] NOT NULL DEFAULT '{}',
  static_host_uuids TEXT[] NOT NULL DEFAULT '{}',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_agent_groups_tenant_name
  ON agent_groups(tenant_id, lower(name));
CREATE INDEX IF NOT EXISTS idx_agent_groups_tenant_priority
  ON agent_groups(tenant_id, priority, name);
`},
	{124, "Tenant agent-group bulk operations with progress and rollback", `
CREATE TABLE IF NOT EXISTS agent_bulk_operations (
  operation_id UUID PRIMARY KEY,
  tenant_id TEXT NOT NULL DEFAULT 'default',
  group_id TEXT NOT NULL DEFAULT '',
  group_name TEXT NOT NULL DEFAULT '',
  action TEXT NOT NULL,
  profile_id TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'queued',
  actor TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  completed_at TIMESTAMPTZ,
  rolled_back_at TIMESTAMPTZ,
  rollback_by TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_agent_bulk_ops_tenant
  ON agent_bulk_operations(tenant_id, created_at DESC);
CREATE TABLE IF NOT EXISTS agent_bulk_operation_items (
  item_id BIGSERIAL PRIMARY KEY,
  operation_id UUID NOT NULL REFERENCES agent_bulk_operations(operation_id) ON DELETE CASCADE,
  tenant_id TEXT NOT NULL DEFAULT 'default',
  host_uuid TEXT NOT NULL,
  hostname TEXT NOT NULL DEFAULT '',
  command_id TEXT NOT NULL DEFAULT '',
  previous_profile_id TEXT NOT NULL DEFAULT '',
  previous_profile_set BOOLEAN NOT NULL DEFAULT FALSE,
  result_profile_id TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'queued',
  error TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE(operation_id, host_uuid)
);
CREATE INDEX IF NOT EXISTS idx_agent_bulk_items_op
  ON agent_bulk_operation_items(operation_id, item_id);
CREATE INDEX IF NOT EXISTS idx_agent_bulk_items_command
  ON agent_bulk_operation_items(command_id) WHERE command_id <> '';
`},
	{125, "Agent quarantine state for fleet containment", `
CREATE TABLE IF NOT EXISTS agent_quarantines (
  host_uuid TEXT PRIMARY KEY REFERENCES assets(host_uuid) ON DELETE CASCADE,
  tenant_id TEXT NOT NULL DEFAULT 'default',
  reason TEXT NOT NULL DEFAULT '',
  quarantined_by TEXT NOT NULL DEFAULT '',
  quarantined_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  released_by TEXT NOT NULL DEFAULT '',
  released_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_agent_quarantines_tenant
  ON agent_quarantines(tenant_id, released_at);
`},
	{126, "Tenant plugin registry with versioned manifests and usage health", `
CREATE TABLE IF NOT EXISTS plugin_registry (
  plugin_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL DEFAULT 'default',
  name TEXT NOT NULL,
  version TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  command TEXT NOT NULL,
  args TEXT[] NOT NULL DEFAULT '{}',
  timeout_seconds INTEGER NOT NULL DEFAULT 30,
  max_memory_mb INTEGER NOT NULL DEFAULT 512,
  max_cpu_percent INTEGER NOT NULL DEFAULT 50,
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  created_by TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, name, version)
);
CREATE INDEX IF NOT EXISTS idx_plugin_registry_tenant
  ON plugin_registry(tenant_id, name, version DESC);
`},
	{127, "Group-targeted agent update policy", `
ALTER TABLE agent_update_policies
  ADD COLUMN IF NOT EXISTS target_group_ids TEXT[] NOT NULL DEFAULT '{}';
`},
	{128, "Staged agent update rollout rings", `
ALTER TABLE agent_update_policies
  ADD COLUMN IF NOT EXISTS rollout_rings JSONB NOT NULL DEFAULT '[]'::jsonb;
`},
	{129, "Agent update rollout promotion gates", `
ALTER TABLE agent_update_policies
  ADD COLUMN IF NOT EXISTS promotion_min_coverage_percent INTEGER NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS promotion_max_command_failure_percent INTEGER NOT NULL DEFAULT 100;
`},
	{130, "Agentless scan credentials, targets, schedules and jobs", `
CREATE TABLE IF NOT EXISTS agentless_credentials (
  credential_id UUID PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  name TEXT NOT NULL,
  auth_type TEXT NOT NULL,
  username TEXT NOT NULL,
  secret_ciphertext TEXT NOT NULL,
  passphrase_ciphertext TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, name)
);
CREATE TABLE IF NOT EXISTS agentless_targets (
  target_id UUID PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  name TEXT NOT NULL,
  address TEXT NOT NULL,
  port INTEGER NOT NULL DEFAULT 22,
  protocol TEXT NOT NULL DEFAULT 'ssh',
  credential_id UUID REFERENCES agentless_credentials(credential_id) ON DELETE SET NULL,
  host_key_fingerprint TEXT NOT NULL,
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  created_by TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, name)
);
CREATE TABLE IF NOT EXISTS agentless_schedules (
  schedule_id UUID PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  name TEXT NOT NULL,
  target_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
  interval_minutes INTEGER NOT NULL DEFAULT 1440,
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  last_run_at TIMESTAMPTZ,
  next_run_at TIMESTAMPTZ,
  created_by TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, name)
);
CREATE TABLE IF NOT EXISTS agentless_scan_jobs (
  job_id UUID PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  schedule_id UUID,
  target_id UUID NOT NULL,
  status TEXT NOT NULL DEFAULT 'queued',
  command TEXT NOT NULL DEFAULT '',
  requested_by TEXT NOT NULL DEFAULT '',
  output TEXT NOT NULL DEFAULT '',
  error TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  started_at TIMESTAMPTZ,
  finished_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_agentless_jobs_queue
  ON agentless_scan_jobs(status, created_at);
CREATE INDEX IF NOT EXISTS idx_agentless_jobs_tenant
  ON agentless_scan_jobs(tenant_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_agentless_schedules_due
  ON agentless_schedules(enabled, next_run_at);
`},
	{131, "Per-API-token rate limits", `
ALTER TABLE api_tokens
  ADD COLUMN IF NOT EXISTS rate_limit_per_minute INTEGER NOT NULL DEFAULT 0;
`},
	{132, "OAuth2 client-credentials clients", `
CREATE TABLE IF NOT EXISTS oauth_clients (
  client_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  name TEXT NOT NULL,
  secret_prefix TEXT NOT NULL DEFAULT '',
  secret_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'viewer',
  permission_group_id UUID,
  token_ttl_seconds INTEGER NOT NULL DEFAULT 3600,
  revoked_at TIMESTAMPTZ,
  created_by TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_used_at TIMESTAMPTZ,
  UNIQUE (tenant_id, name)
);
CREATE INDEX IF NOT EXISTS idx_oauth_clients_tenant ON oauth_clients(tenant_id, created_at DESC);
`},
	{133, "Tenant-level API request rate quota", `
ALTER TABLE tenant_settings
  ADD COLUMN IF NOT EXISTS api_rate_limit_per_minute INTEGER NOT NULL DEFAULT 0;
`},
	{134, "Crisis tabletop drill history", `
CREATE TABLE IF NOT EXISTS crisis_drills (
  drill_id UUID PRIMARY KEY,
  tenant_id TEXT NOT NULL DEFAULT 'default',
  actor TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  scenario_id TEXT NOT NULL DEFAULT '',
  ready BOOLEAN NOT NULL DEFAULT FALSE,
  status TEXT NOT NULL DEFAULT 'gaps',
  score INTEGER NOT NULL DEFAULT 0,
  passed INTEGER NOT NULL DEFAULT 0,
  warnings INTEGER NOT NULL DEFAULT 0,
  failed INTEGER NOT NULL DEFAULT 0,
  report JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_crisis_drills_tenant
  ON crisis_drills(tenant_id, created_at DESC);
`},
	{135, "Automatic crisis containment trigger rules", `
CREATE TABLE IF NOT EXISTS crisis_trigger_rules (
  rule_id UUID PRIMARY KEY,
  tenant_id TEXT NOT NULL DEFAULT 'default',
  name TEXT NOT NULL,
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  scenario_id TEXT NOT NULL DEFAULT '',
  affected_algorithms TEXT[] NOT NULL DEFAULT '{}',
  title TEXT NOT NULL DEFAULT '',
  min_severity INTEGER NOT NULL DEFAULT 5,
  min_findings INTEGER NOT NULL DEFAULT 1,
  auto_contain BOOLEAN NOT NULL DEFAULT FALSE,
  cooldown_minutes INTEGER NOT NULL DEFAULT 60,
  created_by TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_triggered_at TIMESTAMPTZ,
  last_plan_id TEXT NOT NULL DEFAULT '',
  UNIQUE (tenant_id, name)
);
CREATE INDEX IF NOT EXISTS idx_crisis_trigger_rules_tenant
  ON crisis_trigger_rules(tenant_id, enabled);
`},
	{136, "Crisis narrative snapshots and reviewer sign-off", `
CREATE TABLE IF NOT EXISTS crisis_narratives (
  narrative_id UUID PRIMARY KEY,
  tenant_id TEXT NOT NULL DEFAULT 'default',
  plan_id UUID NOT NULL REFERENCES crisis_plans(plan_id) ON DELETE CASCADE,
  created_by TEXT NOT NULL DEFAULT '',
  source TEXT NOT NULL DEFAULT '',
  model TEXT NOT NULL DEFAULT '',
  review_status TEXT NOT NULL DEFAULT 'pending_review',
  review_note TEXT NOT NULL DEFAULT '',
  reviewed_by TEXT NOT NULL DEFAULT '',
  reviewed_at TIMESTAMPTZ,
  report JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_crisis_narratives_plan
  ON crisis_narratives(tenant_id, plan_id, created_at DESC);
`},
	{137, "Crisis narrative audience, manual editing and revisions", `
ALTER TABLE crisis_narratives
  ADD COLUMN IF NOT EXISTS audience TEXT NOT NULL DEFAULT 'executive',
  ADD COLUMN IF NOT EXISTS edited_by TEXT NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS edited_at TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS edit_count INTEGER NOT NULL DEFAULT 0;
CREATE TABLE IF NOT EXISTS crisis_narrative_revisions (
  revision_id UUID PRIMARY KEY,
  narrative_id UUID NOT NULL REFERENCES crisis_narratives(narrative_id) ON DELETE CASCADE,
  tenant_id TEXT NOT NULL DEFAULT 'default',
  revision_number INTEGER NOT NULL,
  report JSONB NOT NULL,
  edited_by TEXT NOT NULL DEFAULT '',
  edit_note TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (narrative_id, revision_number)
);
CREATE INDEX IF NOT EXISTS idx_crisis_narrative_revisions_narrative
  ON crisis_narrative_revisions(tenant_id, narrative_id, revision_number DESC);
`},
	{138, "Crisis active traffic blocking firewall rules", `
ALTER TABLE crisis_plans
  ADD COLUMN IF NOT EXISTS traffic_blocks JSONB NOT NULL DEFAULT '[]'::jsonb;
`},
}

// SchemaVersion returns the number of schema migrations defined in this build.
// It is used for informational reporting (e.g. the release-check endpoint).
func SchemaVersion() int {
	return len(migrations)
}

// GetCredentialOverride returns the stored bcrypt hash and last-updated time for a
// username if a runtime password override exists (AUTH-002). ok is false when none.
func (p *Postgres) GetCredentialOverride(ctx context.Context, username string) ([]byte, time.Time, bool, error) {
	var hash string
	var updated time.Time
	err := p.pool.QueryRow(ctx,
		`SELECT password_hash, updated_at FROM credential_overrides WHERE username = $1`, username).Scan(&hash, &updated)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, time.Time{}, false, nil
	}
	if err != nil {
		return nil, time.Time{}, false, err
	}
	return []byte(hash), updated, true, nil
}

// SetCredentialOverride upserts a runtime password override and returns the new
// updated_at, used to invalidate sessions minted before the change (AUTH-002).
func (p *Postgres) SetCredentialOverride(ctx context.Context, username string, passwordHash []byte) (time.Time, error) {
	var updated time.Time
	err := p.pool.QueryRow(ctx, `
INSERT INTO credential_overrides (username, password_hash, updated_at)
VALUES ($1, $2, now())
ON CONFLICT (username) DO UPDATE SET password_hash = EXCLUDED.password_hash, updated_at = now()
RETURNING updated_at`, username, string(passwordHash)).Scan(&updated)
	return updated, err
}

// ListCredentialOverrides returns username→last-updated for all overrides, used to
// seed the in-memory session-revocation cache at startup (AUTH-002).
func (p *Postgres) ListCredentialOverrides(ctx context.Context) (map[string]time.Time, error) {
	rows, err := p.pool.Query(ctx, `SELECT username, updated_at FROM credential_overrides`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]time.Time)
	for rows.Next() {
		var u string
		var t time.Time
		if err := rows.Scan(&u, &t); err != nil {
			return nil, err
		}
		out[u] = t
	}
	return out, rows.Err()
}

func (p *Postgres) UpsertAgent(ctx context.Context, reg *pb.AgentRegistration, observedIP, tenantID string) error {
	caps, err := json.Marshal(reg.Capabilities)
	if err != nil {
		return err
	}
	if tenantID == "" {
		tenantID = "default"
	}
	// tenant_id is set on first registration only (not in DO UPDATE) so an admin can
	// reassign an asset's tenant without it being reverted on the next heartbeat/register.
	_, err = p.pool.Exec(ctx, `
INSERT INTO assets (host_uuid, hostname, os_name, os_version, arch, execution_mode, capabilities, last_seen, agent_version, observed_ip, dns_name, first_registered_at, last_registered_at, managed_agent, tenant_id)
VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, now(), $8, $9, $2, now(), now(), true, $10)
ON CONFLICT (host_uuid) DO UPDATE SET
  hostname = EXCLUDED.hostname,
  os_name = EXCLUDED.os_name,
  os_version = EXCLUDED.os_version,
  arch = EXCLUDED.arch,
  execution_mode = EXCLUDED.execution_mode,
  capabilities = EXCLUDED.capabilities,
  agent_version = EXCLUDED.agent_version,
  observed_ip = EXCLUDED.observed_ip,
  dns_name = EXCLUDED.dns_name,
  managed_agent = true,
  last_registered_at = now(),
  last_seen = now()`,
		reg.HostUuid, reg.Hostname, reg.OsName, reg.OsVersion, reg.Arch, reg.ExecutionMode, string(caps), reg.AgentVersion, observedIP, tenantID)
	if err != nil {
		return err
	}
	tag, err := p.pool.Exec(ctx, `UPDATE agent_connection_sessions
SET last_seen=now(), observed_ip=$2, agent_version=$3
WHERE session_id=(
  SELECT session_id FROM agent_connection_sessions
  WHERE host_uuid=$1 AND disconnected_at IS NULL AND last_seen >= now() - interval '30 seconds'
  ORDER BY connected_at DESC LIMIT 1
)`, reg.HostUuid, observedIP, reg.AgentVersion)
	if err != nil {
		return err
	}
	if tag.RowsAffected() > 0 {
		return nil
	}
	_, err = p.pool.Exec(ctx, `UPDATE agent_connection_sessions
SET disconnected_at=COALESCE(disconnected_at,last_seen), status='disconnected'
WHERE host_uuid=$1 AND disconnected_at IS NULL`, reg.HostUuid)
	if err != nil {
		return err
	}
	_, err = p.pool.Exec(ctx, `INSERT INTO agent_connection_sessions (session_id, host_uuid, observed_ip, agent_version)
VALUES ($2, $1, $3, $4)`, reg.HostUuid, uuid.NewString(), observedIP, reg.AgentVersion)
	return err
}

func (p *Postgres) InsertTelemetry(ctx context.Context, payload *pb.CbomTelemetryPayload) error {
	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	cycloneDX := payload.CycloneDxJson
	if cycloneDX == "" {
		cycloneDX = "{}"
	}

	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	_, err = tx.Exec(ctx, `
INSERT INTO telemetry_payloads (
  telemetry_id, host_uuid, scan_started, scan_finished, component_count,
  finding_count, network_observation_count, cyclone_dx, payload, received_at
) VALUES ($1, $2, to_timestamp($3), to_timestamp($4), $5, $6, $7, $8::jsonb, $9::jsonb, now())
ON CONFLICT (telemetry_id) DO NOTHING`,
		payload.TelemetryId,
		payload.HostUuid,
		payload.ScanStartedUnix,
		payload.ScanFinishedUnix,
		len(payload.Components),
		len(payload.Findings),
		len(payload.NetworkObservations),
		cycloneDX,
		string(payloadJSON),
	)
	if err != nil {
		return err
	}
	_, _ = tx.Exec(ctx, `UPDATE agent_commands SET status='completed', completed_at=now()
WHERE host_uuid=$1 AND status='executing'`, payload.HostUuid)

	var criticalCount, highCount, maxSeverity int
	for _, finding := range payload.Findings {
		severity := int(finding.Severity)
		if severity > maxSeverity {
			maxSeverity = severity
		}
		if severity >= int(pb.RiskSeverityCritical) {
			criticalCount++
		} else if severity == int(pb.RiskSeverityHigh) {
			highCount++
		}
	}
	_, err = tx.Exec(ctx, `
INSERT INTO scan_runs (
  scan_id, host_uuid, agent_version, os_name, os_version, observed_ip,
  scan_started, scan_finished, received_at, status, component_count, finding_count,
  critical_count, high_count, max_severity, network_observation_count
)
SELECT $1, a.host_uuid, a.agent_version, a.os_name, a.os_version, a.observed_ip,
       to_timestamp($2), to_timestamp($3), now(), 'completed', $4, $5, $6, $7, $8, $9
FROM assets a WHERE a.host_uuid=$10
ON CONFLICT (scan_id) DO NOTHING`,
		payload.TelemetryId, payload.ScanStartedUnix, payload.ScanFinishedUnix,
		len(payload.Components), len(payload.Findings), criticalCount, highCount, maxSeverity,
		len(payload.NetworkObservations), payload.HostUuid)
	if err != nil {
		return err
	}

	for _, f := range payload.Findings {
		evidenceIDs, err := json.Marshal(f.EvidenceIds)
		if err != nil {
			return err
		}
		// Find matching algorithm's confidence
		confidence := 0.82
		for _, comp := range payload.Components {
			if comp.BomRef == f.AssetRef {
				for _, alg := range comp.Algorithms {
					if alg.Name == f.Algorithm {
						confidence = alg.Confidence
						break
					}
				}
			}
		}
		// Deduplicate: match on (asset_ref, algorithm, policy_rule_id), update severity/description if changed
		_, err = tx.Exec(ctx, `
INSERT INTO crypto_findings (
  finding_id, telemetry_id, host_uuid, severity, title, description, asset_ref,
  algorithm, policy_rule_id, migration_profile, evidence_ids, status, updated_by, updated_at, created_at, confidence
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11::jsonb, 'open', '', now(), now(), $12)
ON CONFLICT (asset_ref, algorithm, policy_rule_id) DO UPDATE SET
  severity = EXCLUDED.severity,
  title = EXCLUDED.title,
  description = EXCLUDED.description,
  telemetry_id = EXCLUDED.telemetry_id,
  confidence = EXCLUDED.confidence,
  updated_at = now()
WHERE crypto_findings.status = 'open'`,
			f.FindingId,
			payload.TelemetryId,
			payload.HostUuid,
			f.Severity,
			f.Title,
			f.Description,
			f.AssetRef,
			f.Algorithm,
			f.PolicyRuleId,
			f.MigrationProfile,
			string(evidenceIDs),
			confidence,
		)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `
INSERT INTO finding_occurrences (
  occurrence_id, scan_id, finding_id, host_uuid, severity, title, description,
  asset_ref, algorithm, policy_rule_id, migration_profile, evidence_ids, confidence
) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12::jsonb,$13)
ON CONFLICT (occurrence_id) DO NOTHING`,
			payload.TelemetryId+":"+f.FindingId, payload.TelemetryId, f.FindingId, payload.HostUuid,
			f.Severity, f.Title, f.Description, f.AssetRef, f.Algorithm, f.PolicyRuleId,
			f.MigrationProfile, string(evidenceIDs), confidence)
		if err != nil {
			return err
		}

		// Auto-reopen: if the canonical finding for this (asset_ref, algorithm, policy_rule_id)
		// was previously closed (remediated or accepted_risk), reopen it and record a lifecycle event.
		// We look up by the conflict key tuple — not f.FindingId, which may change between scans.
		var storedFindingID, storedStatus, storedHostUUID string
		err = tx.QueryRow(ctx,
			`SELECT finding_id, status, host_uuid FROM crypto_findings
			 WHERE asset_ref=$1 AND algorithm=$2 AND policy_rule_id=$3`,
			f.AssetRef, f.Algorithm, f.PolicyRuleId,
		).Scan(&storedFindingID, &storedStatus, &storedHostUUID)
		if err == nil && (storedStatus == "remediated" || storedStatus == "accepted_risk") {
			_, err = tx.Exec(ctx,
				`UPDATE crypto_findings
				 SET status='open', reopen_count=reopen_count+1, reopened_at=now(), updated_at=now(), updated_by='system'
				 WHERE finding_id=$1`,
				storedFindingID)
			if err != nil {
				return err
			}
			_, err = tx.Exec(ctx, `
INSERT INTO finding_lifecycle_events (event_id, finding_id, host_uuid, event_type, from_status, to_status, actor, reason, occurred_at)
VALUES ($1, $2, $3, 'reopened', $4, 'open', 'system', 'finding recurred in scan', now())
ON CONFLICT (event_id) DO NOTHING`,
				uuid.New().String(), storedFindingID, storedHostUUID, storedStatus)
			if err != nil {
				return err
			}
		}
	}
	for _, component := range payload.Components {
		algorithms := make([]string, 0, len(component.Algorithms))
		for _, algorithm := range component.Algorithms {
			if algorithm.Name != "" {
				algorithms = append(algorithms, algorithm.Name)
			}
		}
		algorithmJSON, _ := json.Marshal(algorithms)
		dependencyJSON, _ := json.Marshal(component.Dependencies)
		_, err = tx.Exec(ctx, `INSERT INTO scan_components
(scan_id,host_uuid,bom_ref,name,version,component_type,file_path,language,algorithms,dependencies,reachable,scan_finished)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb,$10::jsonb,$11,to_timestamp($12))
ON CONFLICT (scan_id,bom_ref) DO NOTHING`,
			payload.TelemetryId, payload.HostUuid, component.BomRef, component.Name, component.Version, component.ComponentType,
			component.FilePath, component.Language, string(algorithmJSON), string(dependencyJSON), component.Reachable, payload.ScanFinishedUnix)
		if err != nil {
			return err
		}
	}

	// Upsert TLS certificate health data from network observations (WP-018).
	for _, obs := range payload.NetworkObservations {
		if obs.CertificateNotAfterUnix == 0 {
			continue
		}
		raw := sha256.Sum256([]byte(payload.HostUuid + ":" + obs.Endpoint + ":" + obs.CertificateSubject))
		certID := hex.EncodeToString(raw[:8])
		notAfter := time.Unix(obs.CertificateNotAfterUnix, 0).UTC()
		_, _ = tx.Exec(ctx, `
INSERT INTO tls_certificates (cert_id, host_uuid, target, protocol_version, cipher_suite, subject, issuer, not_after, last_seen_at, scan_id)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, now(), $9)
ON CONFLICT (cert_id) DO UPDATE SET
  protocol_version = EXCLUDED.protocol_version,
  cipher_suite = EXCLUDED.cipher_suite,
  subject = EXCLUDED.subject,
  issuer = EXCLUDED.issuer,
  not_after = EXCLUDED.not_after,
  last_seen_at = now(),
  scan_id = EXCLUDED.scan_id`,
			certID, payload.HostUuid, obs.Endpoint, obs.TlsVersion, obs.CipherSuite,
			obs.CertificateSubject, obs.CertificateIssuer, notAfter, payload.TelemetryId)
	}

	return tx.Commit(ctx)
}

func (p *Postgres) InsertMigrationCommand(ctx context.Context, cmd *pb.MigrationCommand) error {
	_, err := p.InsertMigrationCommandWithApproval(ctx, cmd, "", 0, "", "")
	return err
}

// DrainMigrationCommands atomically claims queued migration commands for a host so any
// replica can deliver them after failover/restart. Claimed rows are moved to
// 'delivering'; callers mark them delivered after a successful stream send or requeue
// them if the stream fails.
func (p *Postgres) DrainMigrationCommands(ctx context.Context, hostUUID string) ([]*pb.MigrationCommand, error) {
	rows, err := p.pool.Query(ctx, `
WITH picked AS (
  SELECT command_id FROM migration_transactions
  WHERE host_uuid=$1 AND delivery_status='queued'
    AND approval_status NOT IN ('pending','rejected') AND command_payload IS NOT NULL
    AND NOT EXISTS (SELECT 1 FROM agent_quarantines q WHERE q.host_uuid=$1 AND q.released_at IS NULL)
  ORDER BY issued_at
  FOR UPDATE SKIP LOCKED
  LIMIT 50
)
UPDATE migration_transactions mt
SET delivery_status='delivering', delivered_at=now()
FROM picked
WHERE mt.command_id = picked.command_id
RETURNING mt.command_id, mt.command_payload`, hostUUID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var commands []*pb.MigrationCommand
	for rows.Next() {
		var id string
		var raw []byte
		if err := rows.Scan(&id, &raw); err != nil {
			return nil, err
		}
		var command pb.MigrationCommand
		if err := json.Unmarshal(raw, &command); err != nil {
			return nil, err
		}
		commands = append(commands, &command)
	}
	return commands, rows.Err()
}

func (p *Postgres) MarkMigrationCommandDelivered(ctx context.Context, commandID string) error {
	_, err := p.pool.Exec(ctx, `UPDATE migration_transactions SET delivery_status='delivered', delivered_at=COALESCE(delivered_at,now()) WHERE command_id=$1`, commandID)
	return err
}

// RequeueMigrationCommands returns unacknowledged claims to the queue when a delivery
// stream fails before the agent receives them.
func (p *Postgres) RequeueMigrationCommands(ctx context.Context, hostUUID string) error {
	_, err := p.pool.Exec(ctx, `UPDATE migration_transactions SET delivery_status='queued' WHERE host_uuid=$1 AND delivery_status='delivering'`, hostUUID)
	return err
}

func (p *Postgres) UpdateMigrationStatus(ctx context.Context, report *pb.MigrationStatusReport) error {
	var obsJSON []byte
	if report.ObservedTls != nil {
		obsJSON, _ = json.Marshal(report.ObservedTls)
	}
	var issuedAt time.Time
	err := p.pool.QueryRow(ctx, `
UPDATE migration_transactions
SET state = $2, updated_at = to_timestamp($3), last_error = $4, output = $5, observed_tls = $6
WHERE command_id = $1
RETURNING issued_at`,
		report.CommandId,
		report.State,
		report.ReportedAtUnix,
		report.ErrorVector,
		report.Output,
		obsJSON,
	).Scan(&issuedAt)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	// Record migration duration on terminal states (FEAT-METRICS); skipped on
	// ErrNoRows (no matching transaction, so no issued_at to measure from).
	if err == nil {
		switch report.State {
		case int32(pb.MigrationStateSucceeded):
			metrics.ObserveMigration("succeeded", float64(report.ReportedAtUnix-issuedAt.Unix()))
		case int32(pb.MigrationStateFailed):
			metrics.ObserveMigration("failed", float64(report.ReportedAtUnix-issuedAt.Unix()))
		}
	}
	status := ""
	switch report.State {
	case int32(pb.MigrationStateApplying):
		status = "executing"
	case int32(pb.MigrationStateSucceeded):
		status = "completed"
	case int32(pb.MigrationStateFailed):
		status = "failed"
	}
	if status != "" {
		_, _ = p.pool.Exec(ctx, `UPDATE agent_commands SET status=$2, completed_at=CASE WHEN $2 IN ('completed','failed') THEN now() ELSE completed_at END WHERE command_id=$1`, report.CommandId, status)
	}
	// Real errors returned above; a benign ErrNoRows (unknown command_id) is a no-op.
	return nil
}

func (p *Postgres) GetLatestConfigHash(ctx context.Context, hostUUID, configPath string) (string, error) {
	var raw []byte
	err := p.pool.QueryRow(ctx, `
SELECT payload FROM telemetry_payloads
WHERE host_uuid = $1
ORDER BY received_at DESC
LIMIT 1`, hostUUID).Scan(&raw)
	if err != nil {
		// If no telemetry or no row, return empty without failing
		return "", nil
	}
	var payload pb.CbomTelemetryPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return "", err
	}
	for _, ev := range payload.Evidence {
		if ev.Target == configPath && ev.RawArtifactSha256 != "" {
			return ev.RawArtifactSha256, nil
		}
	}
	return "", nil
}

func (p *Postgres) Overview(ctx context.Context, tenantID string) (*Overview, error) {
	out := &Overview{AlgorithmHistogram: map[string]int64{}}
	// Tenant scope (WP-020): when a tenant is given, every count is restricted to hosts
	// in that tenant. `assetWhere`/`assetAnd` filter the assets table directly; `hostIn`
	// filters child tables (findings, telemetry, migrations) by their host_uuid. With an
	// empty tenant the clauses are blank and the original fleet-wide queries run unchanged.
	// Decommissioned assets (asset_metadata.lifecycle_status='decommissioned')
	// are excluded from fleet/readiness scoring.
	assetAnd := " AND host_uuid NOT IN (SELECT host_uuid FROM asset_metadata WHERE lifecycle_status='decommissioned')"
	hostIn := " AND host_uuid NOT IN (SELECT host_uuid FROM asset_metadata WHERE lifecycle_status='decommissioned')"
	args := []any{}
	if tenantID != "" {
		args = append(args, tenantID)
		assetAnd = " AND tenant_id=$1 AND host_uuid NOT IN (SELECT host_uuid FROM asset_metadata WHERE lifecycle_status='decommissioned')"
		hostIn = " AND host_uuid IN (SELECT host_uuid FROM assets WHERE tenant_id=$1 AND host_uuid NOT IN (SELECT host_uuid FROM asset_metadata WHERE lifecycle_status='decommissioned'))"
	}
	if err := p.pool.QueryRow(ctx, `SELECT count(*) FROM assets WHERE managed_agent`+assetAnd, args...).Scan(&out.Assets); err != nil {
		return nil, err
	}
	// Components = the count of components in each host's LATEST scan (current posture),
	// NOT the cumulative sum across historical scans. telemetry_payloads/scan_components
	// accumulate one row-set per scan, so summing them inflated the tile on every rescan
	// (BUG-AGG-1). Restrict scan_components to the newest scan_id per host; this also makes
	// the tile equal the number of rows the CBOM tab shows.
	if err := p.pool.QueryRow(ctx, `SELECT COALESCE(count(*),0) FROM scan_components WHERE scan_id IN (
  SELECT DISTINCT ON (host_uuid) scan_id FROM scan_runs WHERE 1=1`+hostIn+` ORDER BY host_uuid, scan_finished DESC)`, args...).Scan(&out.Components); err != nil {
		return nil, err
	}
	// Findings = distinct, lifecycle-aware findings (crypto_findings is deduped by
	// asset_ref/algorithm/rule and tracks status), consistent with the critical/high counts
	// below — so the tiles always satisfy critical+high ≤ findings. Summing per-scan
	// finding_count would both inflate and contradict those counts.
	baselineTenant := `COALESCE((SELECT a.tenant_id FROM assets a WHERE a.host_uuid=cf.host_uuid),'default')`
	baselineExclusion := activeBaselineExclusionSQL(baselineTenant)
	if err := p.pool.QueryRow(ctx, `SELECT count(*) FROM crypto_findings cf WHERE 1=1`+hostIn+baselineExclusion, args...).Scan(&out.Findings); err != nil {
		return nil, err
	}
	critArgs := append(append([]any(nil), args...), pb.RiskSeverityCritical)
	if err := p.pool.QueryRow(ctx, `SELECT count(*) FROM crypto_findings cf WHERE severity = $`+fmt.Sprint(len(critArgs))+` AND COALESCE(cf.status,'open') NOT IN ('remediated','accepted_risk','false_positive')`+hostIn+baselineExclusion, critArgs...).Scan(&out.CriticalFindings); err != nil {
		return nil, err
	}
	highArgs := append(append([]any(nil), args...), pb.RiskSeverityHigh)
	if err := p.pool.QueryRow(ctx, `SELECT count(*) FROM crypto_findings cf WHERE severity = $`+fmt.Sprint(len(highArgs))+` AND COALESCE(cf.status,'open') NOT IN ('remediated','accepted_risk','false_positive')`+hostIn+baselineExclusion, highArgs...).Scan(&out.HighFindings); err != nil {
		return nil, err
	}
	migArgs := append(append([]any(nil), args...), pb.MigrationStateSucceeded, pb.MigrationStateFailed)
	if err := p.pool.QueryRow(ctx, `SELECT count(*) FROM migration_transactions WHERE state NOT IN ($`+fmt.Sprint(len(migArgs)-1)+`, $`+fmt.Sprint(len(migArgs))+`)`+hostIn, migArgs...).Scan(&out.OpenMigrations); err != nil {
		return nil, err
	}
	// Count stalled agents using the configured staleness threshold.
	if err := p.pool.QueryRow(ctx, fmt.Sprintf(`SELECT count(*) FROM assets WHERE managed_agent AND last_seen < now() - interval '%d seconds'`, p.stallSeconds)+assetAnd, args...).Scan(&out.StalledAgents); err != nil {
		out.StalledAgents = 0
	}

	// Versioned, explainable, per-tenant-configurable readiness formula
	// (readiness-v2). Triaged findings (remediated, accepted_risk, false_positive)
	// are excluded from open penalties; GracePeriodDays additionally exempts
	// recently created open findings from the penalty.
	readinessCfg, cfgErr := p.GetReadinessConfig(ctx, tenantID)
	if cfgErr != nil || readinessCfg == nil {
		c := readiness.DefaultConfig()
		c.TenantID = tenantID
		readinessCfg = &c
	}
	counts := readiness.Counts{
		StalledAgents: out.StalledAgents,
		TotalFindings: out.Findings,
	}
	// Resolved findings drive the capped remediation bonus.
	_ = p.pool.QueryRow(ctx, `SELECT count(*) FROM crypto_findings cf WHERE status IN ('remediated','accepted_risk')`+hostIn+baselineExclusion, args...).Scan(&counts.ResolvedFindings)

	severityArgs := append(append([]any(nil), args...), readinessCfg.GracePeriodDays)
	graceParam := len(severityArgs)
	sevRows, sevErr := p.pool.Query(ctx, `SELECT severity, count(*),
  count(*) FILTER (WHERE created_at >= now() - make_interval(days => $`+fmt.Sprint(graceParam)+`))
FROM crypto_findings cf
WHERE COALESCE(status,'open') NOT IN ('remediated','accepted_risk','false_positive')`+hostIn+baselineExclusion+`
GROUP BY severity`, severityArgs...)
	if sevErr == nil {
		for sevRows.Next() {
			var severity int
			var openCount, graceCount int64
			if err := sevRows.Scan(&severity, &openCount, &graceCount); err != nil {
				break
			}
			switch int32(severity) {
			case pb.RiskSeverityCritical:
				counts.CriticalOpen, counts.CriticalInGrace = openCount, graceCount
			case pb.RiskSeverityHigh:
				counts.HighOpen, counts.HighInGrace = openCount, graceCount
			case pb.RiskSeverityMedium:
				counts.MediumOpen, counts.MediumInGrace = openCount, graceCount
			case pb.RiskSeverityLow:
				counts.LowOpen, counts.LowInGrace = openCount, graceCount
			}
		}
		sevRows.Close()
	}
	// Fall back to the already-computed critical/high counts if the grouped
	// query failed or returned no rows for those severities.
	if counts.CriticalOpen == 0 && out.CriticalFindings > 0 {
		counts.CriticalOpen = out.CriticalFindings
	}
	if counts.HighOpen == 0 && out.HighFindings > 0 {
		counts.HighOpen = out.HighFindings
	}
	out.MediumFindings = counts.MediumOpen
	out.LowFindings = counts.LowOpen
	result := readiness.Compute(*readinessCfg, counts)
	out.ReadinessScore = result.Score
	out.ReadinessBreakdown = result.Breakdown
	out.ReadinessFormula = readinessCfg.FormulaVersion
	out.ReadinessConfig = readinessCfg

	rows, err := p.pool.Query(ctx, `SELECT algorithm, count(*) FROM crypto_findings cf WHERE COALESCE(status,'open') NOT IN ('remediated','accepted_risk','false_positive')`+hostIn+baselineExclusion+` GROUP BY algorithm ORDER BY count(*) DESC LIMIT 12`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var alg string
		var count int64
		if err := rows.Scan(&alg, &count); err != nil {
			return nil, err
		}
		out.AlgorithmHistogram[alg] = count
	}
	return out, rows.Err()
}

func (p *Postgres) Assets(ctx context.Context, tenantID string) ([]Asset, error) {
	assets, _, err := p.AssetsPaginated(ctx, FleetQueryParams{QueryParams: QueryParams{Limit: 5000, Sort: "last_seen", Order: "desc", TenantID: tenantID}})
	return assets, err
}

func (p *Postgres) assetSelect() string {
	selectSQL := `
SELECT a.host_uuid, a.hostname, a.os_name, a.os_version, a.arch, a.execution_mode,
       a.last_seen,
       -- scan_progress / current_scan_path are LIVE values only meaningful while an
       -- agent is connected and scanning. A disconnected agent freezes at its last
       -- heartbeat, which the UI would otherwise render as misleading "current work".
       -- Report them as zeroed for offline agents so the inventory is honest.
       CASE WHEN a.last_seen < now() - __STALL_INTERVAL__ THEN 0 ELSE a.scan_progress END,
       CASE WHEN a.last_seen < now() - __STALL_INTERVAL__ THEN '' ELSE a.current_scan_path END,
       a.cpu_usage, a.mem_usage,
       CASE WHEN a.last_seen < now() - __STALL_INTERVAL__ THEN 'offline' ELSE a.status END,
       a.total_files_scanned, a.files_skipped, a.agent_version, a.observed_ip, a.dns_name,
       a.first_registered_at, a.last_registered_at,
       COALESCE(sr.scan_id,''), sr.scan_finished, COALESCE(sr.max_severity,0),
       COALESCE((SELECT count(*) FROM crypto_findings cf WHERE cf.host_uuid=a.host_uuid AND cf.status='open'),0)
FROM assets a
LEFT JOIN LATERAL (
  SELECT scan_id, scan_finished, max_severity FROM scan_runs
  WHERE host_uuid=a.host_uuid ORDER BY scan_finished DESC LIMIT 1
) sr ON true`
	return strings.ReplaceAll(selectSQL, "__STALL_INTERVAL__", fmt.Sprintf("interval '%d seconds'", p.stallSeconds))
}

func scanAsset(rows pgx.Rows) ([]Asset, error) {
	var assets []Asset
	for rows.Next() {
		var a Asset
		if err := rows.Scan(
			&a.HostUUID, &a.Hostname, &a.OSName, &a.OSVersion, &a.Arch, &a.ExecutionMode,
			&a.LastSeen, &a.ScanProgress, &a.CurrentScanPath, &a.CPUUsage, &a.MemUsage,
			&a.Status, &a.TotalFilesScanned, &a.FilesSkipped, &a.AgentVersion, &a.ObservedIP, &a.DNSName,
			&a.FirstRegisteredAt, &a.LastRegisteredAt, &a.LastScanID, &a.LastScanFinished,
			&a.LastScanSeverity, &a.OpenFindings,
		); err != nil {
			return nil, err
		}
		assets = append(assets, a)
	}
	return assets, rows.Err()
}

func (p *Postgres) AssetsPaginated(ctx context.Context, params FleetQueryParams) ([]Asset, int64, error) {
	if params.Limit <= 0 {
		params.Limit = 50
	}
	if params.Limit > 5000 {
		params.Limit = 5000
	}
	if params.Offset < 0 {
		params.Offset = 0
	}
	allowedSort := map[string]string{"hostname": "a.hostname", "os_name": "a.os_name", "os_version": "a.os_version",
		"agent_version": "a.agent_version", "observed_ip": "a.observed_ip", "status": "a.status",
		"last_seen": "a.last_seen", "scan_progress": "a.scan_progress",
		"last_scan_severity": "COALESCE(sr.max_severity,0)", "open_findings": "open_findings",
	}
	sortCol := allowedSort[params.Sort]
	if sortCol == "" {
		sortCol = "a.last_seen"
	}
	order := "DESC"
	if params.Order == "asc" {
		order = "ASC"
	}
	args := []any{}
	where := " WHERE a.managed_agent"
	add := func(clause string, value any) {
		args = append(args, value)
		where += clause + "$" + fmt.Sprint(len(args))
	}
	// Row-level tenant scoping (WP-020): restrict to the caller's tenant when set.
	// Accept the embedded QueryParams.TenantID as a fallback for internal callers.
	tenantID := params.TenantID
	if tenantID == "" {
		tenantID = params.QueryParams.TenantID
	}
	if tenantID != "" {
		add(" AND a.tenant_id = ", tenantID)
	}
	if len(params.DepartmentIDs) > 0 {
		args = append(args, params.DepartmentIDs)
		where += fmt.Sprintf(" AND EXISTS (SELECT 1 FROM asset_metadata am WHERE am.host_uuid=a.host_uuid AND am.department_id::text = ANY($%d::text[]))", len(args))
	}
	if params.Search != "" {
		args = append(args, "%"+params.Search+"%")
		n := fmt.Sprint(len(args))
		where += " AND (a.hostname ILIKE $" + n + " OR a.host_uuid ILIKE $" + n + " OR a.os_name ILIKE $" + n + " OR a.os_version ILIKE $" + n + " OR a.agent_version ILIKE $" + n + " OR a.observed_ip ILIKE $" + n + " OR a.dns_name ILIKE $" + n + ")"
	}
	if params.Status != "" {
		// Filter on DERIVED status, not the raw stored value (UX-007): "offline" is
		// computed from staleness and never stored; a scanning agent's stored status
		// is a phase name ("Static Source Analysis", "Uploading results"), never the
		// literal "Scanning". Only "Idle" matched before.
		interval := fmt.Sprintf("interval '%d seconds'", p.stallSeconds)
		switch strings.ToLower(params.Status) {
		case "offline":
			where += " AND a.last_seen < now() - " + interval
		case "idle":
			where += " AND a.last_seen >= now() - " + interval + " AND a.status = 'Idle'"
		case "scanning":
			where += " AND a.last_seen >= now() - " + interval + " AND a.status NOT IN ('Idle', 'offline', '')"
		default:
			add(" AND a.status=", params.Status)
		}
	}
	if params.OSName != "" {
		add(" AND a.os_name=", params.OSName)
	}
	if params.Severity > 0 {
		add(" AND COALESCE(sr.max_severity,0)>=", params.Severity)
	}
	if params.DateFrom != nil {
		add(" AND a.last_seen>=", *params.DateFrom)
	}
	if params.DateTo != nil {
		add(" AND a.last_seen<=", *params.DateTo)
	}
	// Count total matching filters (not the remaining rows after a keyset cursor).
	countWhere := where
	countArgs := append([]any(nil), args...)
	if params.CursorLastSeen != nil {
		// Stable keyset cursor for default ordering (last_seen DESC, host_uuid ASC);
		// new/recent rows before the cursor do not shift subsequent pages.
		sortCol = "a.last_seen"
		order = "DESC"
		params.Offset = 0
		args = append(args, *params.CursorLastSeen)
		timeArg := len(args)
		args = append(args, params.CursorHostUUID)
		hostArg := len(args)
		where += fmt.Sprintf(" AND (a.last_seen < $%d OR (a.last_seen = $%d AND a.host_uuid > $%d))", timeArg, timeArg, hostArg)
	}
	args = append(args, params.Limit, params.Offset)
	limitPlaceholder, offsetPlaceholder := "$"+fmt.Sprint(len(args)-1), "$"+fmt.Sprint(len(args))
	rows, err := p.pool.Query(ctx, p.assetSelect()+where+" ORDER BY "+sortCol+" "+order+", a.host_uuid ASC LIMIT "+limitPlaceholder+" OFFSET "+offsetPlaceholder, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	assets, err := scanAsset(rows)
	if err != nil {
		return nil, 0, err
	}
	var total int64
	if err := p.pool.QueryRow(ctx, "SELECT count(*) FROM ("+p.assetSelect()+countWhere+") fleet", countArgs...).Scan(&total); err != nil {
		total = int64(len(assets))
	}
	return assets, total, nil
}

func (p *Postgres) AgentByID(ctx context.Context, hostUUID string) (*Asset, error) {
	rows, err := p.pool.Query(ctx, p.assetSelect()+" WHERE a.managed_agent AND a.host_uuid=$1", hostUUID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	assets, err := scanAsset(rows)
	if err != nil {
		return nil, err
	}
	if len(assets) == 0 {
		return nil, pgx.ErrNoRows
	}
	return &assets[0], nil
}

// AssetTenant returns the tenant_id that owns an asset (WP-020), or pgx.ErrNoRows if the
// host is unknown. Used to gate per-host detail routes to the caller's tenant.
func (p *Postgres) AssetTenant(ctx context.Context, hostUUID string) (string, error) {
	var tenant string
	err := p.pool.QueryRow(ctx, `SELECT COALESCE(tenant_id,'default') FROM assets WHERE host_uuid=$1`, hostUUID).Scan(&tenant)
	if err != nil {
		return "", err
	}
	return tenant, nil
}

func (p *Postgres) ScanRuns(ctx context.Context, params ScanQueryParams) ([]ScanRun, int64, error) {
	if params.Limit <= 0 || params.Limit > 500 {
		params.Limit = 50
	}
	args := []any{}
	where := " WHERE 1=1"
	add := func(clause string, value any) {
		args = append(args, value)
		where += clause + "$" + fmt.Sprint(len(args))
	}
	if params.HostUUID != "" {
		add(" AND sr.host_uuid=", params.HostUUID)
	}
	if params.Severity > 0 {
		add(" AND sr.max_severity>=", params.Severity)
	}
	if params.DateFrom != nil {
		add(" AND sr.scan_finished>=", *params.DateFrom)
	}
	if params.DateTo != nil {
		add(" AND sr.scan_finished<=", *params.DateTo)
	}
	if params.Search != "" {
		args = append(args, "%"+params.Search+"%")
		n := fmt.Sprint(len(args))
		where += " AND (a.hostname ILIKE $" + n + " OR sr.scan_id ILIKE $" + n + " OR sr.host_uuid ILIKE $" + n + ")"
	}
	allowedSort := map[string]string{"scan_finished": "sr.scan_finished", "hostname": "a.hostname", "max_severity": "sr.max_severity", "finding_count": "sr.finding_count", "status": "sr.status"}
	sortCol := allowedSort[params.Sort]
	if sortCol == "" {
		sortCol = "sr.scan_finished"
	}
	order := "DESC"
	if params.Order == "asc" {
		order = "ASC"
	}
	base := ` FROM scan_runs sr JOIN assets a ON a.host_uuid=sr.host_uuid` + where
	countArgs := append([]any(nil), args...)
	args = append(args, params.Limit, max(params.Offset, 0))
	limitPlaceholder, offsetPlaceholder := "$"+fmt.Sprint(len(args)-1), "$"+fmt.Sprint(len(args))
	rows, err := p.pool.Query(ctx, `SELECT sr.scan_id, sr.host_uuid, a.hostname, sr.agent_version, sr.os_name, sr.os_version, sr.observed_ip,
sr.scan_started, sr.scan_finished, sr.received_at, sr.status, sr.component_count, sr.finding_count, sr.critical_count, sr.high_count, sr.max_severity, sr.network_observation_count`+
		base+" ORDER BY "+sortCol+" "+order+", sr.scan_id LIMIT "+limitPlaceholder+" OFFSET "+offsetPlaceholder, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	scans := []ScanRun{}
	for rows.Next() {
		var s ScanRun
		if err := rows.Scan(&s.ScanID, &s.HostUUID, &s.Hostname, &s.AgentVersion, &s.OSName, &s.OSVersion, &s.ObservedIP,
			&s.ScanStarted, &s.ScanFinished, &s.ReceivedAt, &s.Status, &s.ComponentCount, &s.FindingCount, &s.CriticalCount,
			&s.HighCount, &s.MaxSeverity, &s.NetworkObservationCount); err != nil {
			return nil, 0, err
		}
		scans = append(scans, s)
	}
	var total int64
	if err := p.pool.QueryRow(ctx, "SELECT count(*)"+base, countArgs...).Scan(&total); err != nil {
		total = int64(len(scans))
	}
	return scans, total, rows.Err()
}

func (p *Postgres) ConnectionHistory(ctx context.Context, hostUUID string, params QueryParams) ([]ConnectionSession, int64, error) {
	if params.Limit <= 0 || params.Limit > 500 {
		params.Limit = 50
	}
	offset := max(params.Offset, 0)
	allowedSort := map[string]string{"connected_at": "connected_at", "disconnected_at": "disconnected_at", "last_seen": "last_seen", "observed_ip": "observed_ip", "agent_version": "agent_version", "status": "status"}
	sortCol := allowedSort[params.Sort]
	if sortCol == "" {
		sortCol = "connected_at"
	}
	order := "DESC"
	if params.Order == "asc" {
		order = "ASC"
	}
	args := []any{hostUUID}
	where := " WHERE host_uuid=$1"
	if params.Search != "" {
		args = append(args, "%"+params.Search+"%")
		n := fmt.Sprint(len(args))
		where += " AND (observed_ip ILIKE $" + n + " OR agent_version ILIKE $" + n + " OR status ILIKE $" + n + ")"
	}
	countArgs := append([]any(nil), args...)
	args = append(args, params.Limit, offset)
	rows, err := p.pool.Query(ctx, `SELECT session_id, host_uuid, connected_at, disconnected_at, last_seen, observed_ip, agent_version, status
FROM agent_connection_sessions`+where+` ORDER BY `+sortCol+` `+order+`, session_id LIMIT $`+fmt.Sprint(len(args)-1)+` OFFSET $`+fmt.Sprint(len(args)), args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	sessions := []ConnectionSession{}
	for rows.Next() {
		var s ConnectionSession
		if err := rows.Scan(&s.SessionID, &s.HostUUID, &s.ConnectedAt, &s.DisconnectedAt, &s.LastSeen, &s.ObservedIP, &s.AgentVersion, &s.Status); err != nil {
			return nil, 0, err
		}
		sessions = append(sessions, s)
	}
	var total int64
	_ = p.pool.QueryRow(ctx, `SELECT count(*) FROM agent_connection_sessions`+where, countArgs...).Scan(&total)
	return sessions, total, rows.Err()
}

func (p *Postgres) ReportFindings(ctx context.Context, scanID string, params QueryParams) ([]Finding, int64, error) {
	if params.Limit <= 0 || params.Limit > 500 {
		params.Limit = 100
	}
	offset := max(params.Offset, 0)
	args := []any{scanID}
	where := " WHERE scan_id=$1"
	add := func(clause string, value any) {
		args = append(args, value)
		where += clause + "$" + fmt.Sprint(len(args))
	}
	if params.Search != "" {
		args = append(args, "%"+params.Search+"%")
		n := fmt.Sprint(len(args))
		where += " AND (title ILIKE $" + n + " OR description ILIKE $" + n + " OR asset_ref ILIKE $" + n + " OR algorithm ILIKE $" + n + " OR policy_rule_id ILIKE $" + n + ")"
	}
	if params.Algorithm != "" {
		add(" AND algorithm=", params.Algorithm)
	}
	if params.AssetRef != "" {
		add(" AND asset_ref=", params.AssetRef)
	}
	if params.TenantID != "" {
		// Tenant scope (WP-020): finding_occurrences has no tenant column; scope by host.
		add(" AND host_uuid IN (SELECT host_uuid FROM assets WHERE tenant_id=", params.TenantID)
		where += ")"
	}
	countArgs := append([]any(nil), args...)
	args = append(args, params.Limit, offset)
	rows, err := p.pool.Query(ctx, `SELECT occurrence_id, host_uuid, severity, title, description, asset_ref, algorithm, policy_rule_id,
migration_profile, 'historical', '', created_at, created_at, confidence
FROM finding_occurrences`+where+` ORDER BY severity DESC, created_at DESC LIMIT $`+fmt.Sprint(len(args)-1)+` OFFSET $`+fmt.Sprint(len(args)), args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	findings := []Finding{}
	for rows.Next() {
		var f Finding
		if err := rows.Scan(&f.FindingID, &f.HostUUID, &f.Severity, &f.Title, &f.Description, &f.AssetRef, &f.Algorithm,
			&f.PolicyRuleID, &f.MigrationProfile, &f.Status, &f.UpdatedBy, &f.UpdatedAt, &f.CreatedAt, &f.Confidence); err != nil {
			return nil, 0, err
		}
		findings = append(findings, f)
	}
	var total int64
	_ = p.pool.QueryRow(ctx, `SELECT count(*) FROM finding_occurrences`+where, countArgs...).Scan(&total)
	return findings, total, rows.Err()
}

// FindingsByHost returns all findings recorded in finding_occurrences for the given host UUID,
// ordered by severity descending then creation time descending.
func (p *Postgres) FindingsByHost(ctx context.Context, hostUUID string) ([]Finding, error) {
	rows, err := p.pool.Query(ctx, `SELECT occurrence_id, host_uuid, severity, title, description, asset_ref, algorithm, policy_rule_id,
migration_profile, 'historical', '', created_at, created_at, confidence
FROM finding_occurrences WHERE host_uuid=$1 ORDER BY severity DESC, created_at DESC`, hostUUID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	findings := []Finding{}
	for rows.Next() {
		var f Finding
		if err := rows.Scan(&f.FindingID, &f.HostUUID, &f.Severity, &f.Title, &f.Description, &f.AssetRef, &f.Algorithm,
			&f.PolicyRuleID, &f.MigrationProfile, &f.Status, &f.UpdatedBy, &f.UpdatedAt, &f.CreatedAt, &f.Confidence); err != nil {
			return nil, err
		}
		findings = append(findings, f)
	}
	return findings, rows.Err()
}

func (p *Postgres) EnqueueAgentCommand(ctx context.Context, command *pb.MigrationCommand) error {
	raw, err := json.Marshal(command)
	if err != nil {
		return err
	}
	_, err = p.pool.Exec(ctx, `INSERT INTO agent_commands (command_id,host_uuid,command_payload,status)
VALUES ($1,$2,$3::jsonb,'queued') ON CONFLICT (command_id) DO NOTHING`, command.CommandId, command.HostUuid, string(raw))
	return err
}

func (p *Postgres) DrainAgentCommands(ctx context.Context, hostUUID string) ([]*pb.MigrationCommand, error) {
	rows, err := p.pool.Query(ctx, `SELECT command_id,command_payload FROM agent_commands
WHERE host_uuid=$1 AND status='queued'
  AND NOT EXISTS (SELECT 1 FROM agent_quarantines q WHERE q.host_uuid=$1 AND q.released_at IS NULL)
ORDER BY queued_at`, hostUUID)
	if err != nil {
		return nil, err
	}
	var commands []*pb.MigrationCommand
	for rows.Next() {
		var id string
		var raw []byte
		if err := rows.Scan(&id, &raw); err != nil {
			rows.Close()
			return nil, err
		}
		var command pb.MigrationCommand
		if err := json.Unmarshal(raw, &command); err != nil {
			rows.Close()
			return nil, err
		}
		commands = append(commands, &command)
	}
	rows.Close()
	return commands, rows.Err()
}

// ClaimAgentCommands atomically marks up to 20 queued scan-control commands for
// a host as delivered and returns them. SKIP LOCKED lets concurrent replicas or
// the gRPC stream claim disjoint commands without delivering duplicates.
func (p *Postgres) ClaimAgentCommands(ctx context.Context, hostUUID string) ([]*pb.MigrationCommand, error) {
	rows, err := p.pool.Query(ctx, `
WITH claimed AS (
  SELECT command_id FROM agent_commands
  WHERE host_uuid=$1 AND status='queued'
    AND command_payload->>'target_service'='janus-agent'
    AND NOT EXISTS (SELECT 1 FROM agent_quarantines q WHERE q.host_uuid=$1 AND q.released_at IS NULL)
  ORDER BY queued_at
  LIMIT 20
  FOR UPDATE SKIP LOCKED
)
UPDATE agent_commands c SET status='delivered', delivered_at=now()
FROM claimed WHERE c.command_id=claimed.command_id
RETURNING c.command_id, c.command_payload`, hostUUID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var commands []*pb.MigrationCommand
	for rows.Next() {
		var id string
		var raw []byte
		if err := rows.Scan(&id, &raw); err != nil {
			return nil, err
		}
		var command pb.MigrationCommand
		if err := json.Unmarshal(raw, &command); err != nil {
			return nil, err
		}
		commands = append(commands, &command)
	}
	return commands, rows.Err()
}

func (p *Postgres) MarkAgentCommandDelivered(ctx context.Context, commandID string) error {
	_, err := p.pool.Exec(ctx, `UPDATE agent_commands SET status='delivered',delivered_at=now() WHERE command_id=$1`, commandID)
	return err
}

func (p *Postgres) MarkAgentCommandExecuting(ctx context.Context, commandID string) error {
	_, err := p.pool.Exec(ctx, `UPDATE agent_commands SET status='executing',delivered_at=COALESCE(delivered_at,now()) WHERE command_id=$1`, commandID)
	return err
}

// AckAgentCommand records the terminal outcome reported by the target agent
// over HTTP. The command must belong to hostUUID and target the agent control
// plane; unknown or cross-host IDs return pgx.ErrNoRows.
func (p *Postgres) AckAgentCommand(ctx context.Context, hostUUID, commandID string, success bool, output string) error {
	status := "failed"
	if success {
		status = "completed"
	}
	tag, err := p.pool.Exec(ctx, `UPDATE agent_commands
SET status=$3, delivered_at=COALESCE(delivered_at, now()), completed_at=now(), output=$4
WHERE command_id=$1 AND host_uuid=$2 AND command_payload->>'target_service'='janus-agent'`,
		commandID, hostUUID, status, output)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return pgx.ErrNoRows
	}
	return nil
}

func (p *Postgres) AgentCommand(ctx context.Context, hostUUID, commandID string) (*AgentCommand, error) {
	var command AgentCommand
	var payload []byte
	err := p.pool.QueryRow(ctx, `SELECT command_id,host_uuid,command_payload,status,queued_at,delivered_at,completed_at,output
FROM agent_commands WHERE host_uuid=$1 AND command_id=$2`, hostUUID, commandID).Scan(
		&command.CommandID, &command.HostUUID, &payload, &command.Status, &command.QueuedAt, &command.DeliveredAt, &command.CompletedAt, &command.Output)
	if err != nil {
		return nil, err
	}
	var directive pb.MigrationCommand
	if json.Unmarshal(payload, &directive) == nil {
		command.Command = directive.MigrationProfile
	}
	return &command, nil
}

func (p *Postgres) GetAgentScanConfig(ctx context.Context, hostUUID string) (*AgentScanConfig, error) {
	config := AgentScanConfig{
		HostUUID: hostUUID, ScanRoots: []string{}, ExcludeDirs: []string{},
		IncludeExtensions: []string{}, ScanIntervalSeconds: scanconfig.DefaultScanIntervalSeconds,
		MaxFileBytes: scanconfig.DefaultMaxFileBytes, MaxBinaryBytes: scanconfig.DefaultMaxBinaryBytes, NetworkTargets: []string{},
		EnableBinaryAnalysis: true,
	}
	var raw []byte
	var version, appliedVersion int64
	var appliedAt, updatedAt *time.Time
	var lastError string
	err := p.pool.QueryRow(ctx, `SELECT config, version, applied_version, applied_at, last_error, updated_at
FROM agent_scan_configs WHERE host_uuid=$1`, hostUUID).Scan(&raw, &version, &appliedVersion, &appliedAt, &lastError, &updatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return &config, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, &config); err != nil {
		return nil, err
	}
	config.HostUUID = hostUUID
	config.Configured = true
	config.Version = version
	config.AppliedVersion = appliedVersion
	config.AppliedAt = appliedAt
	config.LastError = lastError
	config.UpdatedAt = updatedAt
	return &config, nil
}

func (p *Postgres) UpdateAgentScanConfig(ctx context.Context, config *AgentScanConfig) error {
	config.Configured = true
	raw, err := json.Marshal(config)
	if err != nil {
		return err
	}
	_, err = p.pool.Exec(ctx, `INSERT INTO agent_scan_configs(host_uuid,config,updated_at,updated_by,version,applied_version,applied_at,last_error)
VALUES($1,$2::jsonb,now(),$3,1,0,NULL,'')
ON CONFLICT(host_uuid) DO UPDATE SET
  config=EXCLUDED.config,
  version=agent_scan_configs.version+1,
  updated_at=now(),
  updated_by=EXCLUDED.updated_by,
  applied_at=NULL,
  last_error=''`,
		config.HostUUID, string(raw), config.UpdatedBy)
	return err
}

// DeleteAgentScanConfig clears the server-side override so the agent rolls
// back to its local janus-agent.toml on its next config poll.
func (p *Postgres) DeleteAgentScanConfig(ctx context.Context, hostUUID string) error {
	_, err := p.pool.Exec(ctx, `DELETE FROM agent_scan_configs WHERE host_uuid=$1`, hostUUID)
	return err
}

// AckAgentScanConfig records which config version the agent actually applied
// (or the validation error it encountered) so the dashboard can show drift.
func (p *Postgres) AckAgentScanConfig(ctx context.Context, hostUUID string, version int64, ackError string) error {
	_, err := p.pool.Exec(ctx, `UPDATE agent_scan_configs
SET applied_version=CASE WHEN $3 = '' THEN GREATEST(applied_version, $2) ELSE applied_version END,
    applied_at=CASE WHEN $3 = '' THEN now() ELSE applied_at END,
    last_error=CASE WHEN version=$2 THEN $3 ELSE last_error END
WHERE host_uuid=$1 AND version >= $2`, hostUUID, version, ackError)
	return err
}

func (p *Postgres) Components(ctx context.Context, limit int, tenantID string) ([]Component, error) {
	if limit <= 0 || limit > 2000 {
		limit = 500
	}
	// Current posture: one payload per host — its LATEST scan — not every historical
	// payload (BUG-AGG-1). Reports/exports built from this must reflect the current fleet
	// state, so repeated rescans must not multiply components. DISTINCT ON picks the newest
	// payload per host; the outer LIMIT then caps how many hosts' payloads we read.
	// Tenant scope (WP-020): telemetry_payloads has no tenant column, so restrict via assets.
	tenantClause := ""
	args := []any{limit}
	if tenantID != "" {
		tenantClause = " WHERE host_uuid IN (SELECT host_uuid FROM assets WHERE tenant_id=$2)"
		args = append(args, tenantID)
	}
	query := `
SELECT telemetry_id, host_uuid, payload FROM (
  SELECT DISTINCT ON (host_uuid) telemetry_id, host_uuid, payload, received_at
  FROM telemetry_payloads` + tenantClause + `
  ORDER BY host_uuid, received_at DESC
) latest
ORDER BY received_at DESC
LIMIT $1`
	rows, err := p.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var components []Component
	for rows.Next() {
		var telemetryID, hostUUID string
		var raw []byte
		if err := rows.Scan(&telemetryID, &hostUUID, &raw); err != nil {
			return nil, err
		}
		var payload pb.CbomTelemetryPayload
		if err := json.Unmarshal(raw, &payload); err != nil {
			continue
		}
		for _, component := range payload.Components {
			algorithms := make([]string, 0, len(component.Algorithms))
			for _, alg := range component.Algorithms {
				if alg.Name != "" {
					algorithms = append(algorithms, alg.Name)
				}
			}
			components = append(components, Component{
				HostUUID:       hostUUID,
				TelemetryID:    telemetryID,
				BomRef:         component.BomRef,
				Name:           component.Name,
				Version:        component.Version,
				ComponentType:  component.ComponentType,
				FilePath:       component.FilePath,
				Language:       component.Language,
				Algorithms:     algorithms,
				Dependencies:   component.Dependencies,
				Reachable:      component.Reachable,
				ScanFinishedAt: payload.ScanFinishedUnix,
			})
			if len(components) >= limit {
				return components, nil
			}
		}
	}
	return components, rows.Err()
}

func (p *Postgres) Findings(ctx context.Context, limit int, tenantID string) ([]Finding, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	// Tenant scope (WP-020): the assets join lets us filter findings to the caller's tenant.
	tenantClause := ""
	args := []any{limit}
	if tenantID != "" {
		tenantClause = " AND a.tenant_id=$2"
		args = append(args, tenantID)
	}
	rows, err := p.pool.Query(ctx, `
SELECT cf.finding_id, cf.host_uuid, cf.severity, cf.title, cf.description, cf.asset_ref, cf.algorithm, cf.policy_rule_id, cf.migration_profile,
       COALESCE(cf.status,'open'), COALESCE(cf.updated_by,''), COALESCE(cf.updated_at, cf.created_at), cf.created_at, cf.confidence,
       cf.telemetry_id, a.hostname, a.agent_version, tp.scan_finished
FROM crypto_findings cf JOIN assets a ON a.host_uuid=cf.host_uuid JOIN telemetry_payloads tp ON tp.telemetry_id=cf.telemetry_id
WHERE 1=1`+tenantClause+`
ORDER BY severity DESC, created_at DESC
LIMIT $1`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var findings []Finding
	for rows.Next() {
		var f Finding
		if err := rows.Scan(
			&f.FindingID, &f.HostUUID, &f.Severity, &f.Title, &f.Description, &f.AssetRef, &f.Algorithm, &f.PolicyRuleID, &f.MigrationProfile,
			&f.Status, &f.UpdatedBy, &f.UpdatedAt, &f.CreatedAt, &f.Confidence,
			&f.TelemetryID, &f.Hostname, &f.AgentVersion, &f.ScanFinished,
		); err != nil {
			return nil, err
		}
		findings = append(findings, f)
	}
	return findings, rows.Err()
}

func (p *Postgres) FindingsPaginated(ctx context.Context, params QueryParams) ([]Finding, int64, error) {
	if params.Limit <= 0 {
		params.Limit = 50
	} else if params.Limit > 500 {
		params.Limit = 500
	}
	if params.Offset < 0 {
		params.Offset = 0
	}
	allowedSort := map[string]string{
		"severity": "severity", "algorithm": "algorithm", "asset_ref": "asset_ref",
		"policy_rule_id": "policy_rule_id", "created_at": "created_at", "status": "status",
		"hostname": "a.hostname", "host_uuid": "cf.host_uuid",
	}
	sortCol, ok := allowedSort[params.Sort]
	if !ok {
		sortCol = "severity"
	}
	order := "DESC"
	if strings.EqualFold(params.Order, "asc") {
		order = "ASC"
	}
	where := " WHERE 1=1"
	args := []any{}
	add := func(clause string, value any) {
		args = append(args, value)
		where += clause + "$" + fmt.Sprint(len(args))
	}
	if params.Search != "" {
		args = append(args, "%"+params.Search+"%")
		n := fmt.Sprint(len(args))
		where += ` AND (cf.title ILIKE $` + n + ` OR cf.description ILIKE $` + n + ` OR cf.asset_ref ILIKE $` + n + ` OR cf.algorithm ILIKE $` + n + ` OR cf.policy_rule_id ILIKE $` + n + ` OR a.hostname ILIKE $` + n + `)`
	}
	if params.TenantID != "" {
		add(" AND a.tenant_id=", params.TenantID) // WP-020 row-level scoping via the asset join
	}
	if len(params.DepartmentIDs) > 0 {
		args = append(args, params.DepartmentIDs)
		where += fmt.Sprintf(" AND a.host_uuid IN (SELECT host_uuid FROM asset_metadata WHERE department_id::text = ANY($%d::text[]))", len(args))
	}
	if params.HostUUID != "" {
		add(" AND cf.host_uuid=", params.HostUUID)
	}
	if params.ScanID != "" {
		add(" AND cf.telemetry_id=", params.ScanID)
	}
	if params.Algorithm != "" {
		add(" AND cf.algorithm=", params.Algorithm)
	}
	if params.AssetRef != "" {
		add(" AND cf.asset_ref=", params.AssetRef)
	}
	if params.Status != "" {
		add(" AND COALESCE(cf.status,'open')=", params.Status)
	}
	if params.SeverityGte > 0 {
		add(" AND cf.severity>=", params.SeverityGte)
	}
	if params.SeverityLte > 0 {
		add(" AND cf.severity<=", params.SeverityLte)
	}
	if params.MinConfidence > 0 {
		add(" AND cf.confidence>=", params.MinConfidence)
	}
	if params.SlaBreached {
		// Mirrors the SLA breach definition used by /api/sla/metrics: an
		// assignment with a due date in the past whose finding is not closed.
		where += ` AND cf.finding_id IN (
			SELECT fa.finding_id FROM finding_assignments fa
			WHERE fa.due_date IS NOT NULL AND fa.due_date < now()
			  AND COALESCE(cf.status,'open') NOT IN ('remediated','resolved','accepted','accepted_risk','false-positive','false_positive')
		)`
	}
	if params.DateFrom != nil {
		add(" AND tp.scan_finished>=", *params.DateFrom)
	}
	if params.DateTo != nil {
		add(" AND tp.scan_finished<=", *params.DateTo)
	}
	if !params.IncludeBaselined {
		where += activeBaselineExclusionSQL("a.tenant_id")
	}
	countWhere := where
	countArgs := append([]any(nil), args...)
	if params.CursorFinding != nil {
		sortCol = "severity"
		order = "DESC"
		params.Offset = 0
		args = append(args, params.CursorFinding.Severity, params.CursorFinding.FindingID)
		sevArg, idArg := len(args)-1, len(args)
		where += fmt.Sprintf(" AND (cf.severity < $%d OR (cf.severity = $%d AND cf.finding_id > $%d))", sevArg, sevArg, idArg)
	}
	args = append(args, params.Limit, params.Offset)
	lp, op := "$"+fmt.Sprint(len(args)-1), "$"+fmt.Sprint(len(args))
	orderCol := "cf." + sortCol
	if strings.HasPrefix(sortCol, "a.") || strings.HasPrefix(sortCol, "cf.") {
		orderCol = sortCol
	}
	query := `SELECT cf.finding_id, cf.host_uuid, cf.severity, cf.title, cf.description, cf.asset_ref, cf.algorithm, cf.policy_rule_id, cf.migration_profile,
				 COALESCE(cf.status,'open'), COALESCE(cf.updated_by,''), COALESCE(cf.updated_at, cf.created_at), cf.created_at, cf.confidence,
				 cf.telemetry_id, a.hostname, a.agent_version, tp.scan_finished
			  FROM crypto_findings cf JOIN assets a ON a.host_uuid=cf.host_uuid JOIN telemetry_payloads tp ON tp.telemetry_id=cf.telemetry_id` + where +
		` ORDER BY ` + orderCol + ` ` + order + `, cf.finding_id ASC LIMIT ` + lp + ` OFFSET ` + op
	rows, err := p.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var findings []Finding
	for rows.Next() {
		var f Finding
		if err := rows.Scan(
			&f.FindingID, &f.HostUUID, &f.Severity, &f.Title, &f.Description, &f.AssetRef, &f.Algorithm, &f.PolicyRuleID, &f.MigrationProfile,
			&f.Status, &f.UpdatedBy, &f.UpdatedAt, &f.CreatedAt, &f.Confidence,
			&f.TelemetryID, &f.Hostname, &f.AgentVersion, &f.ScanFinished,
		); err != nil {
			return nil, 0, err
		}
		findings = append(findings, f)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	countQuery := `SELECT count(*) FROM crypto_findings cf JOIN assets a ON a.host_uuid=cf.host_uuid JOIN telemetry_payloads tp ON tp.telemetry_id=cf.telemetry_id` + countWhere
	var total int64
	if err := p.pool.QueryRow(ctx, countQuery, countArgs...).Scan(&total); err != nil {
		total = int64(len(findings))
	}
	return findings, total, nil
}

func (p *Postgres) ComponentsPaginated(ctx context.Context, params QueryParams) ([]Component, int64, error) {
	if params.Limit <= 0 {
		params.Limit = 100
	} else if params.Limit > 500 {
		params.Limit = 500
	}
	if params.Offset < 0 {
		params.Offset = 0
	}
	allowedSort := map[string]string{
		"name": "name", "version": "version", "component_type": "component_type",
		"file_path": "file_path", "language": "language", "bom_ref": "bom_ref",
		"host_uuid": "host_uuid", "scan_finished": "scan_finished",
	}
	sortCol, ok := allowedSort[params.Sort]
	if !ok {
		sortCol = "scan_finished"
	}
	order := "DESC"
	if strings.EqualFold(params.Order, "asc") {
		order = "ASC"
	}
	args := []any{}
	where := " WHERE 1=1"
	add := func(clause string, value any) {
		args = append(args, value)
		where += clause + "$" + fmt.Sprint(len(args))
	}
	if params.HostUUID != "" {
		add(" AND host_uuid=", params.HostUUID)
	}
	if params.TenantID != "" {
		// scan_components has no tenant column; scope through the owning asset.
		add(" AND host_uuid IN (SELECT host_uuid FROM assets WHERE tenant_id=", params.TenantID)
		where += ")"
	}
	if len(params.DepartmentIDs) > 0 {
		args = append(args, params.DepartmentIDs)
		where += fmt.Sprintf(" AND host_uuid IN (SELECT host_uuid FROM asset_metadata WHERE department_id::text = ANY($%d::text[]))", len(args))
	}
	if params.ScanID != "" {
		add(" AND scan_id=", params.ScanID)
	} else {
		// Current posture by default: restrict to each host's newest scan so repeated agent
		// scans don't surface duplicate/historical component rows (BUG-AGG-1). Combined with
		// the host_uuid/tenant filters above this yields the matching host's latest scan.
		// Pass an explicit scan_id to drill into a specific historical scan.
		where += " AND scan_id IN (SELECT DISTINCT ON (host_uuid) scan_id FROM scan_runs ORDER BY host_uuid, scan_finished DESC)"
	}
	if params.AssetRef != "" {
		add(" AND (bom_ref=", params.AssetRef)
		where += " OR file_path=$" + fmt.Sprint(len(args)) + ")"
	}
	if params.Search != "" {
		args = append(args, "%"+params.Search+"%")
		n := fmt.Sprint(len(args))
		where += " AND (name ILIKE $" + n + " OR file_path ILIKE $" + n + " OR bom_ref ILIKE $" + n + ")"
	}
	countWhere := where
	countArgs := append([]any(nil), args...)
	if params.CursorComponent != nil {
		sortCol = "scan_finished"
		order = "DESC"
		params.Offset = 0
		c := params.CursorComponent
		args = append(args, c.ScanFinished, c.HostUUID, c.BomRef, c.ScanID)
		tArg, hArg, bArg, sArg := len(args)-3, len(args)-2, len(args)-1, len(args)
		where += fmt.Sprintf(` AND (scan_finished < $%d OR (scan_finished = $%d AND (host_uuid > $%d OR (host_uuid = $%d AND (bom_ref > $%d OR (bom_ref = $%d AND scan_id > $%d))))))`,
			tArg, tArg, hArg, hArg, bArg, bArg, sArg)
	}
	args = append(args, params.Limit, max(params.Offset, 0))
	lp, op := "$"+fmt.Sprint(len(args)-1), "$"+fmt.Sprint(len(args))
	rows, err := p.pool.Query(ctx, `SELECT host_uuid,scan_id,bom_ref,name,version,component_type,file_path,language,algorithms,dependencies,reachable,extract(epoch from scan_finished)::bigint,scan_finished
FROM scan_components`+where+` ORDER BY `+sortCol+` `+order+`, host_uuid ASC, bom_ref ASC, scan_id ASC LIMIT `+lp+` OFFSET `+op, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var components []Component
	for rows.Next() {
		var c Component
		var algorithms, dependencies []byte
		if err := rows.Scan(&c.HostUUID, &c.TelemetryID, &c.BomRef, &c.Name, &c.Version, &c.ComponentType, &c.FilePath, &c.Language, &algorithms, &dependencies, &c.Reachable, &c.ScanFinishedAt, &c.ScanFinished); err != nil {
			return nil, 0, err
		}
		_ = json.Unmarshal(algorithms, &c.Algorithms)
		_ = json.Unmarshal(dependencies, &c.Dependencies)
		components = append(components, c)
	}
	var total int64
	_ = p.pool.QueryRow(ctx, `SELECT count(*) FROM scan_components`+countWhere, countArgs...).Scan(&total)
	return components, total, rows.Err()
}

// FindingTenant returns the tenant that owns a finding (via its asset), or
// pgx.ErrNoRows when the finding does not exist. Used to gate child/LLM/status routes.
func (p *Postgres) FindingTenant(ctx context.Context, findingID string) (string, error) {
	var tenant string
	err := p.pool.QueryRow(ctx, `SELECT COALESCE(a.tenant_id,'default') FROM crypto_findings cf JOIN assets a ON a.host_uuid=cf.host_uuid WHERE cf.finding_id=$1`, findingID).Scan(&tenant)
	if err != nil {
		return "", err
	}
	return tenant, nil
}

// FindingDepartmentID returns the asset metadata department of the finding's
// asset, or "" when the asset has no department metadata.
func (p *Postgres) FindingDepartmentID(ctx context.Context, findingID string) (string, error) {
	var departmentID string
	err := p.pool.QueryRow(ctx, `SELECT COALESCE(m.department_id::text,'')
FROM crypto_findings cf JOIN assets a ON a.host_uuid=cf.host_uuid
LEFT JOIN asset_metadata m ON m.host_uuid=a.host_uuid
WHERE cf.finding_id=$1`, findingID).Scan(&departmentID)
	if err != nil {
		return "", err
	}
	return departmentID, nil
}

func (p *Postgres) UpdateFindingStatus(ctx context.Context, findingID, status, updatedBy string) error {
	allowed := map[string]bool{"open": true, "accepted_risk": true, "false_positive": true, "remediated": true}
	if !allowed[status] {
		return errors.New("invalid status value")
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx) //nolint:errcheck

	var fromStatus, hostUUID string
	if err := tx.QueryRow(ctx,
		`SELECT status, host_uuid FROM crypto_findings WHERE finding_id=$1`,
		findingID).Scan(&fromStatus, &hostUUID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return errors.New("finding not found")
		}
		return err
	}

	if _, err := tx.Exec(ctx,
		`UPDATE crypto_findings SET status=$2, updated_by=$3, updated_at=now() WHERE finding_id=$1`,
		findingID, status, updatedBy); err != nil {
		return err
	}

	evt := &FindingLifecycleEvent{
		EventID:    uuid.New().String(),
		FindingID:  findingID,
		HostUUID:   hostUUID,
		EventType:  "status_change",
		FromStatus: fromStatus,
		ToStatus:   status,
		Actor:      updatedBy,
		Reason:     "",
	}
	if _, err := tx.Exec(ctx, `
INSERT INTO finding_lifecycle_events (event_id, finding_id, host_uuid, event_type, from_status, to_status, actor, reason, occurred_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, now())
ON CONFLICT (event_id) DO NOTHING`,
		evt.EventID, evt.FindingID, evt.HostUUID, evt.EventType,
		evt.FromStatus, evt.ToStatus, evt.Actor, evt.Reason); err != nil {
		return err
	}

	return tx.Commit(ctx)
}

func (p *Postgres) Migrations(ctx context.Context, tenantID string) ([]Migration, error) {
	// Tenant scope (WP-020): restrict to migrations whose host belongs to the tenant.
	hostIn := ""
	args := []any{}
	if tenantID != "" {
		args = append(args, tenantID)
		hostIn = " AND host_uuid IN (SELECT host_uuid FROM assets WHERE tenant_id=$1)"
	}
	rows, err := p.pool.Query(ctx, `
SELECT command_id, host_uuid, target_service, migration_profile, target_kem, target_signature, config_path,
       state, dry_run, issued_at, updated_at, last_error, output, observed_tls, change_ticket
FROM migration_transactions
WHERE 1=1`+hostIn+`
ORDER BY updated_at DESC
LIMIT 200`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var migrations []Migration
	for rows.Next() {
		var m Migration
		var obsJSON []byte
		if err := rows.Scan(
			&m.CommandID, &m.HostUUID, &m.TargetService, &m.MigrationProfile, &m.TargetKEM, &m.TargetSignature, &m.ConfigPath,
			&m.State, &m.DryRun, &m.IssuedAt, &m.UpdatedAt, &m.LastError, &m.Output, &obsJSON, &m.ChangeTicket,
		); err != nil {
			return nil, err
		}
		if len(obsJSON) > 0 {
			var obs pb.NetworkObservation
			if err := json.Unmarshal(obsJSON, &obs); err == nil {
				m.ObservedTLS = &obs
			}
		}
		migrations = append(migrations, m)
	}
	return migrations, rows.Err()
}

// GetMigrationByCommandID returns one tenant-scoped migration transaction by
// command ID (pgx.ErrNoRows when absent or owned by another tenant).
func (p *Postgres) GetMigrationByCommandID(ctx context.Context, tenantID, commandID string) (*Migration, error) {
	args := []any{commandID}
	hostIn := ""
	if tenantID != "" {
		args = append(args, tenantID)
		hostIn = " AND host_uuid IN (SELECT host_uuid FROM assets WHERE tenant_id=$2)"
	}
	rows, err := p.pool.Query(ctx, `
SELECT command_id, host_uuid, target_service, migration_profile, target_kem, target_signature, config_path,
       state, dry_run, issued_at, updated_at, last_error, output, observed_tls, change_ticket
FROM migration_transactions
WHERE command_id=$1`+hostIn, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return nil, err
		}
		return nil, pgx.ErrNoRows
	}
	var m Migration
	var obsJSON []byte
	if err := rows.Scan(
		&m.CommandID, &m.HostUUID, &m.TargetService, &m.MigrationProfile, &m.TargetKEM, &m.TargetSignature, &m.ConfigPath,
		&m.State, &m.DryRun, &m.IssuedAt, &m.UpdatedAt, &m.LastError, &m.Output, &obsJSON, &m.ChangeTicket,
	); err != nil {
		return nil, err
	}
	if len(obsJSON) > 0 {
		var obs pb.NetworkObservation
		if err := json.Unmarshal(obsJSON, &obs); err == nil {
			m.ObservedTLS = &obs
		}
	}
	return &m, rows.Err()
}

func (p *Postgres) UpdateAgentHeartbeat(ctx context.Context, hb *AgentHeartbeat) error {
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	metricsPresent := hb.MetricsPresent == nil || *hb.MetricsPresent
	_, err = tx.Exec(ctx, `
UPDATE assets
SET scan_progress = $2,
    current_scan_path = $3,
    cpu_usage = CASE WHEN $8 THEN $4 ELSE cpu_usage END,
    mem_usage = CASE WHEN $8 THEN $5 ELSE mem_usage END,
    status = $6,
    total_files_scanned = $7,
    files_skipped = $9,
    last_seen = now()
WHERE host_uuid = $1`,
		hb.HostUUID, hb.ScanProgress, hb.CurrentScanPath, hb.CPUUsage, hb.MemUsage, hb.Status, hb.TotalFilesScanned, metricsPresent, hb.FilesSkipped)
	if err != nil {
		return err
	}
	_, _ = tx.Exec(ctx, `UPDATE agent_connection_sessions SET last_seen=now(), status=$2 WHERE session_id=(
SELECT session_id FROM agent_connection_sessions WHERE host_uuid=$1 AND disconnected_at IS NULL ORDER BY connected_at DESC LIMIT 1)`, hb.HostUUID, hb.Status)
	_, err = tx.Exec(ctx, `INSERT INTO agent_progress_events
(event_id, host_uuid, progress, current_path, status, files_processed, cpu_usage, mem_usage)
SELECT $1,$2,$3,$4,$5,$6,$7,$8
WHERE NOT EXISTS (
  SELECT 1 FROM (
    SELECT progress, current_path, status, files_processed
    FROM agent_progress_events WHERE host_uuid=$2
    ORDER BY recorded_at DESC LIMIT 1
  ) latest
  WHERE latest.progress=$3 AND latest.current_path=$4 AND latest.status=$5 AND latest.files_processed=$6
)`,
		uuid.NewString(), hb.HostUUID, hb.ScanProgress, hb.CurrentScanPath, hb.Status, hb.TotalFilesScanned, hb.CPUUsage, hb.MemUsage)
	if err != nil {
		return err
	}
	return tx.Commit(ctx)
}

const schemaSQL = `
CREATE TABLE IF NOT EXISTS assets (
  host_uuid TEXT PRIMARY KEY,
  hostname TEXT NOT NULL,
  os_name TEXT NOT NULL,
  os_version TEXT NOT NULL,
  arch TEXT NOT NULL,
  execution_mode INTEGER NOT NULL,
  capabilities JSONB NOT NULL DEFAULT '[]'::jsonb,
  last_seen TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS telemetry_payloads (
  telemetry_id TEXT PRIMARY KEY,
  host_uuid TEXT NOT NULL REFERENCES assets(host_uuid) ON DELETE CASCADE,
  scan_started TIMESTAMPTZ NOT NULL,
  scan_finished TIMESTAMPTZ NOT NULL,
  component_count INTEGER NOT NULL,
  finding_count INTEGER NOT NULL,
  network_observation_count INTEGER NOT NULL,
  cyclone_dx JSONB,
  payload JSONB NOT NULL,
  received_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS crypto_findings (
  finding_id TEXT PRIMARY KEY,
  telemetry_id TEXT NOT NULL REFERENCES telemetry_payloads(telemetry_id) ON DELETE CASCADE,
  host_uuid TEXT NOT NULL REFERENCES assets(host_uuid) ON DELETE CASCADE,
  severity INTEGER NOT NULL,
  title TEXT NOT NULL,
  description TEXT NOT NULL,
  asset_ref TEXT NOT NULL,
  algorithm TEXT NOT NULL,
  policy_rule_id TEXT NOT NULL,
  migration_profile TEXT NOT NULL,
  evidence_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
  status TEXT NOT NULL DEFAULT 'open',
  updated_by TEXT NOT NULL DEFAULT '',
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (asset_ref, algorithm, policy_rule_id)
);

CREATE TABLE IF NOT EXISTS migration_transactions (
  command_id TEXT PRIMARY KEY,
  host_uuid TEXT NOT NULL REFERENCES assets(host_uuid) ON DELETE CASCADE,
  target_service TEXT NOT NULL,
  migration_profile TEXT NOT NULL,
  target_kem TEXT NOT NULL,
  target_signature TEXT NOT NULL,
  config_path TEXT NOT NULL,
  state INTEGER NOT NULL,
  dry_run BOOLEAN NOT NULL,
  issued_at TIMESTAMPTZ NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_error TEXT NOT NULL DEFAULT '',
  output TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_crypto_findings_host_uuid ON crypto_findings(host_uuid);
CREATE INDEX IF NOT EXISTS idx_crypto_findings_severity ON crypto_findings(severity);
CREATE INDEX IF NOT EXISTS idx_migration_transactions_host_uuid ON migration_transactions(host_uuid);
`

type FleetConfig struct {
	ConfigID      string              `json:"config_id"`
	TenantID      string              `json:"tenant_id,omitempty"`
	ExcludeDirs   string              `json:"exclude_dirs"`
	MinKeySize    int                 `json:"min_key_size"`
	ScanSchedule  string              `json:"scan_schedule"`
	LLMApiKey     string              `json:"llm_api_key"`
	LLMApiUrl     string              `json:"llm_api_url"`
	ProfileID     string              `json:"profile_id,omitempty"`
	AppliedGroups []AppliedAgentGroup `json:"applied_groups,omitempty"`
	UpdatedAt     time.Time           `json:"updated_at"`
}

// AppliedAgentGroup describes one group that contributed to an agent's
// effective fleet configuration, ordered from highest to lowest precedence.
type AppliedAgentGroup struct {
	GroupID  string `json:"group_id"`
	Name     string `json:"name"`
	Priority int    `json:"priority"`
}

// AgentGroup is a tenant-scoped group of agents selected statically by host
// UUID and/or dynamically by asset metadata/OS criteria. Its profile (when set)
// overrides the tenant fleet defaults for matching agents.
type AgentGroup struct {
	GroupID               string    `json:"group_id"`
	TenantID              string    `json:"tenant_id,omitempty"`
	Name                  string    `json:"name"`
	Description           string    `json:"description,omitempty"`
	Priority              int       `json:"priority"`
	Enabled               bool      `json:"enabled"`
	ProfileID             string    `json:"profile_id,omitempty"`
	MatchTags             []string  `json:"match_tags"`
	MatchBusinessServices []string  `json:"match_business_services"`
	MatchCriticalities    []string  `json:"match_criticalities"`
	MatchOS               []string  `json:"match_os"`
	StaticHostUUIDs       []string  `json:"static_host_uuids"`
	CreatedBy             string    `json:"created_by,omitempty"`
	CreatedAt             time.Time `json:"created_at,omitempty"`
	UpdatedAt             time.Time `json:"updated_at,omitempty"`
}

// AgentGroupMember is one asset matching an agent group's selectors.
type AgentGroupMember struct {
	HostUUID        string   `json:"host_uuid"`
	Hostname        string   `json:"hostname,omitempty"`
	OSName          string   `json:"os_name,omitempty"`
	BusinessService string   `json:"business_service,omitempty"`
	Criticality     string   `json:"criticality,omitempty"`
	Tags            []string `json:"tags"`
}

var (
	ErrBulkOperationNotRollbackable   = errors.New("bulk operation cannot be rolled back")
	ErrBulkOperationAlreadyRolledBack = errors.New("bulk operation already rolled back")
)

// AgentBulkOperation is a tenant-scoped bulk action applied to all members of
// an agent group. Scan actions enqueue per-agent scan-control commands; the
// assign-profile action updates direct profile mappings and records the prior
// mapping for rollback. Progress is derived from item/command state on read.
type AgentBulkOperation struct {
	OperationID     string                   `json:"operation_id"`
	TenantID        string                   `json:"tenant_id,omitempty"`
	GroupID         string                   `json:"group_id"`
	GroupName       string                   `json:"group_name,omitempty"`
	Action          string                   `json:"action"`
	ProfileID       string                   `json:"profile_id,omitempty"`
	Status          string                   `json:"status"`
	Actor           string                   `json:"actor,omitempty"`
	TotalItems      int                      `json:"total_items"`
	CompletedItems  int                      `json:"completed_items"`
	FailedItems     int                      `json:"failed_items"`
	PendingItems    int                      `json:"pending_items"`
	RolledBackItems int                      `json:"rolled_back_items"`
	Items           []AgentBulkOperationItem `json:"items,omitempty"`
	CreatedAt       time.Time                `json:"created_at"`
	UpdatedAt       time.Time                `json:"updated_at"`
	CompletedAt     *time.Time               `json:"completed_at,omitempty"`
	RolledBackAt    *time.Time               `json:"rolled_back_at,omitempty"`
	RollbackBy      string                   `json:"rollback_by,omitempty"`
}

// AgentHealthSnapshot is one managed agent's health/activity summary used by
// fleet health alerting and diagnostic bundles.
type AgentHealthSnapshot struct {
	HostUUID         string     `json:"host_uuid"`
	Hostname         string     `json:"hostname,omitempty"`
	OSName           string     `json:"os_name,omitempty"`
	AgentVersion     string     `json:"agent_version,omitempty"`
	Status           string     `json:"status,omitempty"`
	LifecycleStatus  string     `json:"lifecycle_status,omitempty"`
	LastSeen         time.Time  `json:"last_seen"`
	Stalled          bool       `json:"stalled"`
	Quarantined      bool       `json:"quarantined"`
	QuarantineReason string     `json:"quarantine_reason,omitempty"`
	QuarantinedBy    string     `json:"quarantined_by,omitempty"`
	QuarantinedAt    *time.Time `json:"quarantined_at,omitempty"`
	CommandTotal     int        `json:"command_total_24h"`
	CommandFailed    int        `json:"command_failed_24h"`
}

// PluginRegistryEntry is one tenant-scoped plugin manifest version. Manifest
// signing happens in the API layer using the server command signing key so the
// key never leaves configuration. AgentsReporting/LastReportedAt are derived
// from latest-scan plugin components.
type PluginRegistryEntry struct {
	PluginID        string     `json:"plugin_id"`
	TenantID        string     `json:"tenant_id,omitempty"`
	Name            string     `json:"name"`
	Version         string     `json:"version"`
	Description     string     `json:"description,omitempty"`
	Command         string     `json:"command"`
	Args            []string   `json:"args"`
	TimeoutSeconds  int        `json:"timeout_seconds"`
	MaxMemoryMB     int        `json:"max_memory_mb"`
	MaxCPUPercent   int        `json:"max_cpu_percent"`
	Enabled         bool       `json:"enabled"`
	CreatedBy       string     `json:"created_by,omitempty"`
	CreatedAt       time.Time  `json:"created_at,omitempty"`
	UpdatedAt       time.Time  `json:"updated_at,omitempty"`
	AgentsReporting int        `json:"agents_reporting"`
	LastReportedAt  *time.Time `json:"last_reported_at,omitempty"`
	Health          string     `json:"health,omitempty"`
}

// AgentBulkOperationItem tracks one agent's participation in a bulk operation.
type AgentBulkOperationItem struct {
	ItemID             int64     `json:"item_id,omitempty"`
	OperationID        string    `json:"operation_id,omitempty"`
	HostUUID           string    `json:"host_uuid"`
	Hostname           string    `json:"hostname,omitempty"`
	CommandID          string    `json:"command_id,omitempty"`
	Status             string    `json:"status"`
	Error              string    `json:"error,omitempty"`
	PreviousProfileID  string    `json:"previous_profile_id,omitempty"`
	PreviousProfileSet bool      `json:"previous_profile_set,omitempty"`
	ResultProfileID    string    `json:"result_profile_id,omitempty"`
	UpdatedAt          time.Time `json:"updated_at,omitempty"`
}

type AuditLog struct {
	Seq       int64     `json:"-"`
	LogID     string    `json:"log_id"`
	Username  string    `json:"username"`
	Action    string    `json:"action"`
	Details   string    `json:"details"`
	TenantID  string    `json:"tenant_id,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	PrevHash  string    `json:"prev_hash,omitempty"`
	EntryHash string    `json:"entry_hash,omitempty"`
}

// AuditLogCursor is the keyset position for tenant audit logs ordered by
// sequence DESC (newest appended entry first).
type AuditLogCursor struct {
	Seq int64
}

// AuditChainResult is the outcome of verifying the tamper-evident audit-log hash chain.
type AuditChainResult struct {
	Valid          bool   `json:"valid"`
	EntriesChecked int    `json:"entries_checked"`
	BrokenAtLogID  string `json:"broken_at_log_id,omitempty"`
	Reason         string `json:"reason,omitempty"`
}

// AgentCredential is a per-agent identity record (WP-029 P1): a stable agent_id plus a
// status for per-agent revocation. The key is HKDF-derived from the server master on
// demand (key_mode='derived', nothing stored) or, for non-HSM setups, kept encrypted in
// KeyEnc (key_mode='stored'). KeyEnc is never serialized to clients.
type AgentCredential struct {
	AgentID       string     `json:"agent_id"`
	HostUUID      string     `json:"host_uuid,omitempty"`
	KeyMode       string     `json:"key_mode"`
	KeyEnc        []byte     `json:"-"`
	Status        string     `json:"status"`
	Label         string     `json:"label,omitempty"`
	TenantID      string     `json:"tenant_id,omitempty"`
	EnrolledBy    string     `json:"enrolled_by,omitempty"`
	EnrolledAt    time.Time  `json:"enrolled_at"`
	LastAuthAt    *time.Time `json:"last_auth_at,omitempty"`
	RevokedAt     *time.Time `json:"revoked_at,omitempty"`
	RevokedReason string     `json:"revoked_reason,omitempty"`
}

// AgentEnrollmentToken is a single-use, TTL-bounded, tenant/label/host-scoped
// credential that lets a new agent exchange a bearer token for its own
// per-agent identity without copying the shared agent secrets. Only the
// SHA-256 hash of the token is persisted.
type AgentEnrollmentToken struct {
	TokenID       string     `json:"token_id"`
	TokenHash     string     `json:"-"`
	TenantID      string     `json:"tenant_id"`
	Label         string     `json:"label,omitempty"`
	HostUUID      string     `json:"host_uuid,omitempty"`
	CreatedBy     string     `json:"created_by,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
	ExpiresAt     time.Time  `json:"expires_at"`
	UsedAt        *time.Time `json:"used_at,omitempty"`
	UsedByAgentID string     `json:"used_by_agent_id,omitempty"`
	RevokedAt     *time.Time `json:"revoked_at,omitempty"`
}

// Status reports active/used/revoked/expired for display purposes.
func (t AgentEnrollmentToken) Status(now time.Time) string {
	switch {
	case t.RevokedAt != nil:
		return "revoked"
	case t.UsedAt != nil:
		return "used"
	case !t.ExpiresAt.After(now):
		return "expired"
	default:
		return "active"
	}
}

// LocalUser is an administrator-managed dashboard account stored in PostgreSQL
// (distinct from env-seeded/config accounts). PasswordHash and MFASecret are
// never serialized to clients.
type LocalUser struct {
	UserID            string     `json:"user_id"`
	Username          string     `json:"username"`
	PasswordHash      string     `json:"-"`
	Role              string     `json:"role"`
	TenantID          string     `json:"tenant_id"`
	Status            string     `json:"status"`
	MFASecret         string     `json:"-"`
	MFAEnabled        bool       `json:"mfa_enabled"`
	PermissionGroupID *string    `json:"permission_group_id,omitempty"`
	FailedAttempts    int        `json:"failed_attempts,omitempty"`
	LockedUntil       *time.Time `json:"locked_until,omitempty"`
	LastLoginAt       *time.Time `json:"last_login_at,omitempty"`
	CreatedAt         time.Time  `json:"created_at"`
	UpdatedAt         time.Time  `json:"updated_at"`
}

// PermissionGroup is a tenant-scoped custom permission set assignable to local
// users for scoped RBAC. When assigned, JWT sessions carry its permissions and
// authorization checks require an explicit matching resource:action grant.
type PermissionGroup struct {
	GroupID      string    `json:"group_id"`
	TenantID     string    `json:"tenant_id,omitempty"`
	Name         string    `json:"name"`
	Description  string    `json:"description,omitempty"`
	Permissions  []string  `json:"permissions"`
	DepartmentID string    `json:"department_id,omitempty"`
	CreatedBy    string    `json:"created_by,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// TenantMembership grants an existing local user access to an additional
// tenant with a role override scoped to that tenant.
type TenantMembership struct {
	Username  string    `json:"username"`
	TenantID  string    `json:"tenant_id"`
	Role      string    `json:"role"`
	CreatedBy string    `json:"created_by,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// SCIMProfile holds the SCIM-managed attributes that are not part of the
// local user table (externalId and primary email). Keyed by username.
type SCIMProfile struct {
	Username   string    `json:"username"`
	ExternalID string    `json:"external_id"`
	Email      string    `json:"email"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// APIToken is a scoped service-account credential. Only the SHA-256 hash and a
// short display prefix are persisted; the plaintext token is returned once at
// creation. Role/tenant scope requests made with the token.
type APIToken struct {
	TokenID            string     `json:"token_id"`
	Name               string     `json:"name"`
	Prefix             string     `json:"prefix,omitempty"`
	TokenHash          string     `json:"-"`
	Role               string     `json:"role"`
	TenantID           string     `json:"tenant_id"`
	PermissionGroupID  *string    `json:"permission_group_id,omitempty"`
	CreatedBy          string     `json:"created_by,omitempty"`
	CreatedAt          time.Time  `json:"created_at"`
	ExpiresAt          *time.Time `json:"expires_at,omitempty"`
	RevokedAt          *time.Time `json:"revoked_at,omitempty"`
	LastUsedAt         *time.Time `json:"last_used_at,omitempty"`
	RateLimitPerMinute int        `json:"rate_limit_per_minute"`
}

// TenantPolicyProfile is a tenant-local policy profile override. Version names
// are scoped by tenant so two tenants can evolve the same version independently.
type TenantPolicyProfile struct {
	TenantID    string    `json:"tenant_id"`
	Version     string    `json:"version"`
	ProfileJSON string    `json:"-"`
	UpdatedBy   string    `json:"updated_by,omitempty"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// TenantLLMConfig is a tenant-scoped LLM provider configuration. The API key
// is stored encrypted (APIKeyCiphertext, serialized as JSON "-") and never
// returned by the API; CapabilityMode is one of disabled/analysis_only/
// suggest_remediation.
type TenantLLMConfig struct {
	TenantID                string    `json:"tenant_id"`
	Enabled                 bool      `json:"enabled"`
	CapabilityMode          string    `json:"capability_mode"`
	BaseURL                 string    `json:"base_url"`
	APIKeyCiphertext        string    `json:"-"`
	ModelAnalysis           string    `json:"model_analysis"`
	ModelRemediation        string    `json:"model_remediation"`
	MaxRequestsPerMinute    int       `json:"max_requests_per_minute"`
	MaxTokensPerRequest     int       `json:"max_tokens_per_request"`
	MaxTokensPerDay         int       `json:"max_tokens_per_day"`
	MaxTokensPerUserPerDay  int       `json:"max_tokens_per_user_per_day"`
	InputCostPerMillionUSD  float64   `json:"input_cost_per_million_usd"`
	OutputCostPerMillionUSD float64   `json:"output_cost_per_million_usd"`
	MaxCostUSDPerDay        float64   `json:"max_cost_usd_per_day"`
	MaxCostUSDPerUserPerDay float64   `json:"max_cost_usd_per_user_per_day"`
	AirGapped               bool      `json:"air_gapped"`
	ProviderRegion          string    `json:"provider_region,omitempty"`
	TimeoutSeconds          int       `json:"timeout_seconds"`
	UpdatedBy               string    `json:"updated_by,omitempty"`
	UpdatedAt               time.Time `json:"updated_at,omitempty"`
}

// TenantPolicyRevision is an immutable snapshot of a tenant policy profile
// written by create/update/import/rollback. Revisions are tenant-scoped and
// append-only; the current profile lives in tenant_policy_profiles.
type TenantPolicyRevision struct {
	RevisionID  int64     `json:"revision_id"`
	TenantID    string    `json:"tenant_id"`
	Version     string    `json:"version"`
	Action      string    `json:"action"`
	ProfileJSON string    `json:"-"`
	ChangedBy   string    `json:"changed_by,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
}

// TenantSettings holds tenant-scoped branding, support contacts and quotas.
var (
	// ErrTenantLegalHold is returned when a retention purge or DSAR erasure is
	// attempted while the tenant has legal_hold enabled.
	ErrTenantLegalHold = errors.New("tenant is under legal hold")
)

type TenantSettings struct {
	TenantID                  string    `json:"tenant_id"`
	DisplayName               string    `json:"display_name"`
	PrimaryColor              string    `json:"primary_color"`
	SupportEmail              string    `json:"support_email"`
	SupportURL                string    `json:"support_url"`
	MaxAPITokens              int       `json:"max_api_tokens"`
	MaxLocalUsers             int       `json:"max_local_users"`
	APIRateLimitPerMinute     int       `json:"api_rate_limit_per_minute"`
	LegalHold                 bool      `json:"legal_hold"`
	LegalHoldReason           string    `json:"legal_hold_reason,omitempty"`
	DataRegion                string    `json:"data_region,omitempty"`
	ConsentLLMProcessing      bool      `json:"consent_llm_processing"`
	ConsentBinaryAnalysis     bool      `json:"consent_binary_analysis"`
	ConsentMemoryScraping     bool      `json:"consent_memory_scraping"`
	EnforceMaintenanceWindows bool      `json:"enforce_maintenance_windows"`
	RequireChangeTicket       bool      `json:"require_change_ticket"`
	UpdatedBy                 string    `json:"updated_by,omitempty"`
	UpdatedAt                 time.Time `json:"updated_at,omitempty"`
}

// DefaultTenantSettings returns tenant settings defaults for tenants without a row.
func DefaultTenantSettings(tenantID string) *TenantSettings {
	return &TenantSettings{
		TenantID:              tenantID,
		PrimaryColor:          "#11845b",
		ConsentLLMProcessing:  true,
		ConsentBinaryAnalysis: true,
		ConsentMemoryScraping: true,
	}
}

// OIDCAuthState is a short-lived, single-use authorization-code state binding
// the browser session (PKCE verifier, nonce, redirect URI) to a tenant.
type OIDCAuthState struct {
	StateHash    string
	TenantID     string
	CodeVerifier string
	Nonce        string
	RedirectURI  string
	ExpiresAt    time.Time
}

// TenantPolicyState records the active policy profile version for a tenant.
type TenantPolicyState struct {
	TenantID             string     `json:"tenant_id"`
	ActiveVersion        string     `json:"active_version"`
	ScheduledVersion     string     `json:"scheduled_version,omitempty"`
	ScheduledEffectiveAt *time.Time `json:"scheduled_effective_at,omitempty"`
	ScheduledBy          string     `json:"scheduled_by,omitempty"`
	UpdatedBy            string     `json:"updated_by,omitempty"`
	UpdatedAt            time.Time  `json:"updated_at"`
}

// ComplianceException is an operator-approved, time-bounded exception that excludes a rule
// (optionally scoped to one asset) from compliance failure until it expires or is revoked
// (WP-017). It never deletes findings — it only marks them excepted in compliance scoring.
type ComplianceException struct {
	ExceptionID string     `json:"exception_id"`
	TenantID    string     `json:"tenant_id,omitempty"`
	RuleID      string     `json:"rule_id"`
	AssetRef    string     `json:"asset_ref,omitempty"`
	Reason      string     `json:"reason"`
	RequestedBy string     `json:"requested_by,omitempty"`
	ApprovedBy  string     `json:"approved_by,omitempty"`
	Status      string     `json:"status"`
	CreatedAt   time.Time  `json:"created_at"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
}

// Active reports whether the exception is in force at time `now`: status "active" and either
// no expiry or an expiry still in the future.
func (e ComplianceException) Active(now time.Time) bool {
	if e.Status != "active" {
		return false
	}
	return e.ExpiresAt == nil || e.ExpiresAt.After(now)
}

// Tenant is an isolation boundary (WP-020 row-level multi-tenancy). Assets (and, as scoping
// rolls out, other resources) carry a tenant_id; a login only sees its own tenant's data.
type Tenant struct {
	TenantID  string    `json:"tenant_id"`
	Name      string    `json:"name"`
	Status    string    `json:"status"`
	CreatedAt time.Time `json:"created_at"`
}

// ExceptionSuppresses reports whether any active exception in `exs` covers (ruleID, assetRef)
// at time `now`. A rule-scoped exception (empty AssetRef) covers every asset for that rule; an
// asset-scoped one covers only the matching asset. Used by compliance scoring to exclude an
// accepted-risk finding without deleting it (WP-017).
func ExceptionSuppresses(exs []ComplianceException, ruleID, assetRef string, now time.Time) bool {
	for _, e := range exs {
		if !e.Active(now) || e.RuleID != ruleID {
			continue
		}
		if e.AssetRef == "" || e.AssetRef == assetRef {
			return true
		}
	}
	return false
}

func (p *Postgres) GetFleetConfig(ctx context.Context) (*FleetConfig, error) {
	return p.GetFleetConfigForTenant(ctx, "default")
}

func (p *Postgres) UpdateFleetConfig(ctx context.Context, fc *FleetConfig) error {
	return p.UpdateFleetConfigForTenant(ctx, "default", fc)
}

// GetFleetConfigForTenant returns the fleet-wide scan/LLM defaults for one
// tenant, lazily seeding sensible defaults when no row exists yet.
func (p *Postgres) GetFleetConfigForTenant(ctx context.Context, tenantID string) (*FleetConfig, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	var fc FleetConfig
	err := p.pool.QueryRow(ctx, `SELECT config_id, COALESCE(tenant_id,'default'), exclude_dirs, min_key_size, scan_schedule, llm_api_key, llm_api_url, updated_at
FROM fleet_configs WHERE tenant_id=$1 LIMIT 1`, tenantID).Scan(&fc.ConfigID, &fc.TenantID, &fc.ExcludeDirs, &fc.MinKeySize, &fc.ScanSchedule, &fc.LLMApiKey, &fc.LLMApiUrl, &fc.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		_, _ = p.pool.Exec(ctx, `INSERT INTO fleet_configs (config_id, tenant_id, exclude_dirs, min_key_size, scan_schedule, llm_api_key, llm_api_url)
VALUES ($1, $2, '.git, target, node_modules, dist, .venv, temp', 2048, 'daily', '', 'https://api.openai.com/v1')
ON CONFLICT (tenant_id) DO NOTHING`, "cfg:"+tenantID, tenantID)
		err = p.pool.QueryRow(ctx, `SELECT config_id, COALESCE(tenant_id,'default'), exclude_dirs, min_key_size, scan_schedule, llm_api_key, llm_api_url, updated_at
FROM fleet_configs WHERE tenant_id=$1 LIMIT 1`, tenantID).Scan(&fc.ConfigID, &fc.TenantID, &fc.ExcludeDirs, &fc.MinKeySize, &fc.ScanSchedule, &fc.LLMApiKey, &fc.LLMApiUrl, &fc.UpdatedAt)
	}
	if err != nil {
		return nil, err
	}
	return &fc, nil
}

func (p *Postgres) UpdateFleetConfigForTenant(ctx context.Context, tenantID string, fc *FleetConfig) error {
	if tenantID == "" {
		tenantID = "default"
	}
	fc.TenantID = tenantID
	if fc.ConfigID == "" {
		fc.ConfigID = "cfg:" + tenantID
	}
	_, err := p.pool.Exec(ctx, `
INSERT INTO fleet_configs (config_id, tenant_id, exclude_dirs, min_key_size, scan_schedule, llm_api_key, llm_api_url, updated_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, now())
ON CONFLICT (tenant_id) DO UPDATE SET
  exclude_dirs = EXCLUDED.exclude_dirs,
  min_key_size = EXCLUDED.min_key_size,
  scan_schedule = EXCLUDED.scan_schedule,
  llm_api_key = EXCLUDED.llm_api_key,
  llm_api_url = EXCLUDED.llm_api_url,
  updated_at = now()`,
		fc.ConfigID, tenantID, fc.ExcludeDirs, fc.MinKeySize, fc.ScanSchedule, fc.LLMApiKey, fc.LLMApiUrl)
	return err
}

func (p *Postgres) GetAuditLogs(ctx context.Context) ([]AuditLog, error) {
	rows, err := p.pool.Query(ctx, `SELECT log_id, username, action, details, created_at, prev_hash, entry_hash FROM audit_logs ORDER BY seq DESC LIMIT 100`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var logs []AuditLog
	for rows.Next() {
		var al AuditLog
		if err := rows.Scan(&al.LogID, &al.Username, &al.Action, &al.Details, &al.CreatedAt, &al.PrevHash, &al.EntryHash); err != nil {
			return nil, err
		}
		logs = append(logs, al)
	}
	return logs, nil
}

// auditChainLockKey serializes hash-chain appends to audit_logs through a pg
// advisory lock so concurrent inserts cannot fork the chain (FEAT-AUDIT-TAMPER).
const auditChainLockKey int64 = 0x4a414e55534c4f47 // "JANUSLOG"

// auditEntryHash chains an audit entry to its predecessor: SHA-256 over the previous
// entry's hash plus this entry's content. created_at is hashed at microsecond
// precision to match Postgres TIMESTAMPTZ storage so verification is stable.
func auditEntryHash(prev, logID, username, action, details string, createdAt time.Time) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s\n%s\n%s\n%s\n%s\n%d", prev, logID, username, action, details, createdAt.UnixMicro())
	return hex.EncodeToString(h.Sum(nil))
}

// InsertAuditLog appends a tamper-evident, hash-chained audit entry. Each row stores
// prev_hash (the previous entry's hash) and entry_hash (its own), so editing,
// deleting, inserting, or reordering any row is detectable via VerifyAuditChain.
func (p *Postgres) InsertAuditLog(ctx context.Context, al *AuditLog) (err error) {
	defer func() {
		if err != nil {
			metrics.ObserveAuditFailure()
			slog.Error("audit log append failed", "action", al.Action, "error", err)
		}
	}()
	if al.LogID == "" {
		al.LogID = uuid.NewString()
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, auditChainLockKey); err != nil {
		return err
	}
	var prev string
	err = tx.QueryRow(ctx, `SELECT entry_hash FROM audit_logs WHERE entry_hash <> '' ORDER BY seq DESC LIMIT 1`).Scan(&prev)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	createdAt := time.Now().UTC().Truncate(time.Microsecond)
	entryHash := auditEntryHash(prev, al.LogID, al.Username, al.Action, al.Details, createdAt)
	tenantID := al.TenantID
	if tenantID == "" {
		tenantID = "default"
	}
	if _, err := tx.Exec(ctx,
		`INSERT INTO audit_logs (log_id, username, action, details, tenant_id, created_at, prev_hash, entry_hash) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
		al.LogID, al.Username, al.Action, al.Details, tenantID, createdAt, prev, entryHash); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	al.CreatedAt = createdAt
	al.TenantID = tenantID
	al.PrevHash = prev
	al.EntryHash = entryHash
	return nil
}

// ListAuditLogsByTenant returns the newest audit entries scoped to one tenant.
func (p *Postgres) ListAuditLogsByTenant(ctx context.Context, tenantID string, limit int) ([]AuditLog, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := p.pool.Query(ctx, `SELECT log_id, username, action, details, tenant_id, created_at, prev_hash, entry_hash
FROM audit_logs WHERE tenant_id=$1 ORDER BY seq DESC LIMIT $2`, tenantID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var logs []AuditLog
	for rows.Next() {
		var al AuditLog
		if err := rows.Scan(&al.LogID, &al.Username, &al.Action, &al.Details, &al.TenantID, &al.CreatedAt, &al.PrevHash, &al.EntryHash); err != nil {
			return nil, err
		}
		logs = append(logs, al)
	}
	return logs, rows.Err()
}

// ListAuditLogsByTenantPage returns one keyset page of tenant audit entries
// ordered by append sequence DESC along with the filtered total.
func (p *Postgres) ListAuditLogsByTenantPage(ctx context.Context, tenantID string, limit int, cursor *AuditLogCursor) ([]AuditLog, int64, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	var total int64
	if err := p.pool.QueryRow(ctx, `SELECT count(*) FROM audit_logs WHERE tenant_id=$1`, tenantID).Scan(&total); err != nil {
		return nil, 0, err
	}
	args := []any{tenantID}
	where := " WHERE tenant_id=$1"
	if cursor != nil && cursor.Seq > 0 {
		args = append(args, cursor.Seq)
		where += fmt.Sprintf(" AND seq < $%d", len(args))
	}
	args = append(args, limit)
	rows, err := p.pool.Query(ctx, `SELECT seq, log_id, username, action, details, tenant_id, created_at, prev_hash, entry_hash
FROM audit_logs`+where+` ORDER BY seq DESC LIMIT $`+fmt.Sprint(len(args)), args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []AuditLog{}
	for rows.Next() {
		var al AuditLog
		if err := rows.Scan(&al.Seq, &al.LogID, &al.Username, &al.Action, &al.Details, &al.TenantID, &al.CreatedAt, &al.PrevHash, &al.EntryHash); err != nil {
			return nil, 0, err
		}
		out = append(out, al)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	return out, total, nil
}

// VerifyAuditChain walks the hash-chained audit entries in append order and confirms
// each links to its predecessor and hashes to its stored value. Any edited, deleted,
// inserted, or reordered row breaks the chain (FEAT-AUDIT-TAMPER).
func (p *Postgres) VerifyAuditChain(ctx context.Context) (*AuditChainResult, error) {
	rows, err := p.pool.Query(ctx,
		`SELECT log_id, username, action, details, created_at, prev_hash, entry_hash
		   FROM audit_logs WHERE entry_hash <> '' ORDER BY seq ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	expectedPrev := ""
	count := 0
	for rows.Next() {
		var logID, username, action, details, prevHash, entryHash string
		var createdAt time.Time
		if err := rows.Scan(&logID, &username, &action, &details, &createdAt, &prevHash, &entryHash); err != nil {
			return nil, err
		}
		if prevHash != expectedPrev {
			return &AuditChainResult{Valid: false, EntriesChecked: count, BrokenAtLogID: logID,
				Reason: "chain link mismatch (entry inserted, deleted, or reordered)"}, nil
		}
		if auditEntryHash(prevHash, logID, username, action, details, createdAt) != entryHash {
			return &AuditChainResult{Valid: false, EntriesChecked: count, BrokenAtLogID: logID,
				Reason: "entry hash mismatch (row content was modified)"}, nil
		}
		expectedPrev = entryHash
		count++
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return &AuditChainResult{Valid: true, EntriesChecked: count}, nil
}

// GetAgentCredential returns the per-agent identity record (incl. KeyEnc), or
// pgx.ErrNoRows if the agent_id is unknown (WP-029 P1).
func (p *Postgres) GetAgentCredential(ctx context.Context, agentID string) (*AgentCredential, error) {
	var c AgentCredential
	err := p.pool.QueryRow(ctx,
		`SELECT agent_id, COALESCE(host_uuid,''), key_mode, key_enc, status, label, COALESCE(tenant_id,'default'), enrolled_by, enrolled_at, last_auth_at, revoked_at, revoked_reason
		   FROM agent_credentials WHERE agent_id = $1`, agentID).
		Scan(&c.AgentID, &c.HostUUID, &c.KeyMode, &c.KeyEnc, &c.Status, &c.Label, &c.TenantID, &c.EnrolledBy, &c.EnrolledAt, &c.LastAuthAt, &c.RevokedAt, &c.RevokedReason)
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// UpsertAgentCredential creates or updates an agent identity (enrollment).
func (p *Postgres) UpsertAgentCredential(ctx context.Context, c *AgentCredential) error {
	if c.AgentID == "" {
		return fmt.Errorf("agent_id is required")
	}
	if c.KeyMode == "" {
		c.KeyMode = "derived"
	}
	if c.Status == "" {
		c.Status = "active"
	}
	if c.TenantID == "" {
		c.TenantID = "default"
	}
	_, err := p.pool.Exec(ctx, `
INSERT INTO agent_credentials (agent_id, host_uuid, key_mode, key_enc, status, label, tenant_id, enrolled_by)
VALUES ($1, NULLIF($2,''), $3, $4, $5, $6, $7, $8)
ON CONFLICT (agent_id) DO UPDATE SET
  host_uuid = EXCLUDED.host_uuid,
  key_mode = EXCLUDED.key_mode,
  key_enc = EXCLUDED.key_enc,
  status = EXCLUDED.status,
  label = EXCLUDED.label,
  tenant_id = EXCLUDED.tenant_id,
  enrolled_by = EXCLUDED.enrolled_by`,
		c.AgentID, c.HostUUID, c.KeyMode, c.KeyEnc, c.Status, c.Label, c.TenantID, c.EnrolledBy)
	return err
}

// SetAgentCredentialStatus transitions an agent between active/disabled/revoked.
// Revoking stamps revoked_at + reason; any other status clears them.
func (p *Postgres) SetAgentCredentialStatus(ctx context.Context, agentID, status, reason string) error {
	_, err := p.pool.Exec(ctx, `
UPDATE agent_credentials
SET status = $2,
    revoked_at = CASE WHEN $2 = 'revoked' THEN now() ELSE NULL END,
    revoked_reason = CASE WHEN $2 = 'revoked' THEN $3 ELSE '' END
WHERE agent_id = $1`, agentID, status, reason)
	return err
}

// ListAgentCredentials returns all agent identities (without key material).
func (p *Postgres) ListAgentCredentials(ctx context.Context) ([]AgentCredential, error) {
	rows, err := p.pool.Query(ctx,
		`SELECT agent_id, COALESCE(host_uuid,''), key_mode, status, label, COALESCE(tenant_id,'default'), enrolled_by, enrolled_at, last_auth_at, revoked_at, revoked_reason
		   FROM agent_credentials ORDER BY enrolled_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AgentCredential
	for rows.Next() {
		var c AgentCredential
		if err := rows.Scan(&c.AgentID, &c.HostUUID, &c.KeyMode, &c.Status, &c.Label, &c.TenantID, &c.EnrolledBy, &c.EnrolledAt, &c.LastAuthAt, &c.RevokedAt, &c.RevokedReason); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// TouchAgentCredential bumps last_auth_at after a successful authentication.
func (p *Postgres) TouchAgentCredential(ctx context.Context, agentID string) error {
	_, err := p.pool.Exec(ctx, `UPDATE agent_credentials SET last_auth_at = now() WHERE agent_id = $1`, agentID)
	return err
}

// GetLocalUser returns an administrator-managed user by username (pgx.ErrNoRows if absent).
func (p *Postgres) GetLocalUser(ctx context.Context, username string) (*LocalUser, error) {
	var u LocalUser
	var permissionGroupID string
	err := p.pool.QueryRow(ctx, `SELECT user_id, username, password_hash, role, tenant_id, status, mfa_secret, mfa_enabled,
  COALESCE(permission_group_id::text,''), failed_attempts, locked_until, last_login_at, created_at, updated_at
FROM local_users WHERE username=$1`, username).Scan(
		&u.UserID, &u.Username, &u.PasswordHash, &u.Role, &u.TenantID, &u.Status, &u.MFASecret, &u.MFAEnabled,
		&permissionGroupID, &u.FailedAttempts, &u.LockedUntil, &u.LastLoginAt, &u.CreatedAt, &u.UpdatedAt)
	if err != nil {
		return nil, err
	}
	if permissionGroupID != "" {
		u.PermissionGroupID = &permissionGroupID
	}
	return &u, nil
}

// UpsertLocalUser creates or updates a local account (preserving user_id and MFA state on update).
func (p *Postgres) UpsertLocalUser(ctx context.Context, u *LocalUser) error {
	if u.Username == "" || u.PasswordHash == "" {
		return fmt.Errorf("username and password_hash are required")
	}
	if u.UserID == "" {
		u.UserID = uuid.NewString()
	}
	if u.Role == "" {
		u.Role = "viewer"
	}
	if u.TenantID == "" {
		u.TenantID = "default"
	}
	if u.Status == "" {
		u.Status = "active"
	}
	err := p.pool.QueryRow(ctx, `INSERT INTO local_users (user_id, username, password_hash, role, tenant_id, status, permission_group_id)
VALUES ($1,$2,$3,$4,$5,$6,$7)
ON CONFLICT (username) DO UPDATE SET
  password_hash=EXCLUDED.password_hash,
  failed_attempts=CASE WHEN local_users.password_hash IS DISTINCT FROM EXCLUDED.password_hash THEN 0 ELSE local_users.failed_attempts END,
  locked_until=CASE WHEN local_users.password_hash IS DISTINCT FROM EXCLUDED.password_hash THEN NULL ELSE local_users.locked_until END,
  role=EXCLUDED.role,
  tenant_id=EXCLUDED.tenant_id,
  status=EXCLUDED.status,
  permission_group_id=EXCLUDED.permission_group_id,
  updated_at=now()
RETURNING user_id, created_at, updated_at`,
		u.UserID, u.Username, u.PasswordHash, u.Role, u.TenantID, u.Status, u.PermissionGroupID).Scan(&u.UserID, &u.CreatedAt, &u.UpdatedAt)
	return err
}

// SetLocalUserMFA stores the TOTP secret and enabled flag for a local user.
func (p *Postgres) SetLocalUserMFA(ctx context.Context, username, secret string, enabled bool) error {
	tag, err := p.pool.Exec(ctx, `UPDATE local_users SET mfa_secret=$2, mfa_enabled=$3, updated_at=now() WHERE username=$1`, username, secret, enabled)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return pgx.ErrNoRows
	}
	return nil
}

// GetSCIMProfile returns the SCIM provisioning attributes for a local user.
// Returns pgx.ErrNoRows when the user has no SCIM profile row yet.
func (p *Postgres) GetSCIMProfile(ctx context.Context, username string) (*SCIMProfile, error) {
	var prof SCIMProfile
	err := p.pool.QueryRow(ctx, `SELECT username, external_id, email, updated_at
FROM scim_user_profiles WHERE username=$1`, username).Scan(&prof.Username, &prof.ExternalID, &prof.Email, &prof.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &prof, nil
}

// ListSCIMProfilesForTenant returns SCIM profiles keyed by username for one
// tenant (tenant isolation comes from local_users.tenant_id).
func (p *Postgres) ListSCIMProfilesForTenant(ctx context.Context, tenantID string) (map[string]SCIMProfile, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	rows, err := p.pool.Query(ctx, `SELECT p.username, p.external_id, p.email, p.updated_at
FROM scim_user_profiles p JOIN local_users u ON u.username = p.username
WHERE u.tenant_id=$1`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]SCIMProfile{}
	for rows.Next() {
		var prof SCIMProfile
		if err := rows.Scan(&prof.Username, &prof.ExternalID, &prof.Email, &prof.UpdatedAt); err != nil {
			return nil, err
		}
		out[prof.Username] = prof
	}
	return out, rows.Err()
}

// UpsertSCIMProfile creates or updates a user's externalId/email attributes.
func (p *Postgres) UpsertSCIMProfile(ctx context.Context, prof *SCIMProfile) error {
	if prof == nil || prof.Username == "" {
		return fmt.Errorf("username is required")
	}
	err := p.pool.QueryRow(ctx, `INSERT INTO scim_user_profiles (username, external_id, email, updated_at)
VALUES ($1,$2,$3,now())
ON CONFLICT (username) DO UPDATE SET
  external_id=EXCLUDED.external_id,
  email=EXCLUDED.email,
  updated_at=now()
RETURNING updated_at`, prof.Username, prof.ExternalID, prof.Email).Scan(&prof.UpdatedAt)
	return err
}

func (p *Postgres) DeleteLocalUser(ctx context.Context, username string) error {
	_, err := p.pool.Exec(ctx, `DELETE FROM local_users WHERE username=$1`, username)
	if err != nil {
		return err
	}
	// Clear any mirrored session-revocation override for the deleted account.
	_, err = p.pool.Exec(ctx, `DELETE FROM credential_overrides WHERE username=$1`, username)
	return err
}

func (p *Postgres) ListLocalUsers(ctx context.Context, tenantID string) ([]LocalUser, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	rows, err := p.pool.Query(ctx, `SELECT user_id, username, password_hash, role, tenant_id, status, mfa_secret, mfa_enabled,
  COALESCE(permission_group_id::text,''), failed_attempts, locked_until, last_login_at, created_at, updated_at
FROM local_users WHERE tenant_id=$1 ORDER BY username`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []LocalUser{}
	for rows.Next() {
		var u LocalUser
		var permissionGroupID string
		if err := rows.Scan(&u.UserID, &u.Username, &u.PasswordHash, &u.Role, &u.TenantID, &u.Status, &u.MFASecret, &u.MFAEnabled,
			&permissionGroupID, &u.FailedAttempts, &u.LockedUntil, &u.LastLoginAt, &u.CreatedAt, &u.UpdatedAt); err != nil {
			return nil, err
		}
		if permissionGroupID != "" {
			u.PermissionGroupID = &permissionGroupID
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// RecordLoginFailure increments the failed-attempt counter and locks the account
// until now+lockDuration once maxAttempts is reached. It returns the lock expiry
// time when locked (zero time when not locked).
func (p *Postgres) RecordLoginFailure(ctx context.Context, username string, maxAttempts int, lockDuration time.Duration) (time.Time, error) {
	if maxAttempts <= 0 {
		maxAttempts = 5
	}
	var lockedUntil *time.Time
	err := p.pool.QueryRow(ctx, `UPDATE local_users
SET failed_attempts = failed_attempts + 1,
    locked_until = CASE WHEN failed_attempts + 1 >= $2 THEN now() + make_interval(secs => $3) ELSE locked_until END,
    updated_at = now()
WHERE username=$1
RETURNING locked_until`, username, maxAttempts, lockDuration.Seconds()).Scan(&lockedUntil)
	if errors.Is(err, pgx.ErrNoRows) {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, err
	}
	if lockedUntil == nil {
		return time.Time{}, nil
	}
	return *lockedUntil, nil
}

func (p *Postgres) RecordLoginSuccess(ctx context.Context, username string) error {
	_, err := p.pool.Exec(ctx, `UPDATE local_users
SET failed_attempts=0, locked_until=NULL, last_login_at=now(), updated_at=now()
WHERE username=$1`, username)
	return err
}

func (p *Postgres) CreateAPIToken(ctx context.Context, t *APIToken) error {
	if t.TokenID == "" {
		t.TokenID = uuid.NewString()
	}
	if t.Role == "" {
		t.Role = "viewer"
	}
	if t.TenantID == "" {
		t.TenantID = "default"
	}
	var groupParam any
	if t.PermissionGroupID != nil {
		groupParam = *t.PermissionGroupID
	}
	return p.pool.QueryRow(ctx, `INSERT INTO api_tokens
(token_id, name, token_prefix, token_hash, role, tenant_id, permission_group_id, created_by, expires_at, rate_limit_per_minute)
VALUES ($1,$2,$3,$4,$5,$6,$7::uuid,$8,$9,$10)
RETURNING created_at`,
		t.TokenID, t.Name, t.Prefix, t.TokenHash, t.Role, t.TenantID, groupParam, t.CreatedBy, t.ExpiresAt, t.RateLimitPerMinute).Scan(&t.CreatedAt)
}

func (p *Postgres) GetAPITokenByHash(ctx context.Context, tokenHash string) (*APIToken, error) {
	var t APIToken
	var permissionGroupID string
	err := p.pool.QueryRow(ctx, `SELECT token_id, name, token_prefix, token_hash, role, tenant_id, COALESCE(permission_group_id::text,''), created_by, created_at, expires_at, revoked_at, last_used_at, rate_limit_per_minute
FROM api_tokens WHERE token_hash=$1`, tokenHash).Scan(
		&t.TokenID, &t.Name, &t.Prefix, &t.TokenHash, &t.Role, &t.TenantID, &permissionGroupID,
		&t.CreatedBy, &t.CreatedAt, &t.ExpiresAt, &t.RevokedAt, &t.LastUsedAt, &t.RateLimitPerMinute)
	if err != nil {
		return nil, err
	}
	if permissionGroupID != "" {
		t.PermissionGroupID = &permissionGroupID
	}
	return &t, nil
}

func (p *Postgres) ListAPITokens(ctx context.Context, tenantID string) ([]APIToken, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	rows, err := p.pool.Query(ctx, `SELECT token_id, name, token_prefix, token_hash, role, tenant_id, COALESCE(permission_group_id::text,''), created_by, created_at, expires_at, revoked_at, last_used_at, rate_limit_per_minute
FROM api_tokens WHERE tenant_id=$1 ORDER BY created_at DESC`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []APIToken{}
	for rows.Next() {
		var t APIToken
		var permissionGroupID string
		if err := rows.Scan(&t.TokenID, &t.Name, &t.Prefix, &t.TokenHash, &t.Role, &t.TenantID, &permissionGroupID,
			&t.CreatedBy, &t.CreatedAt, &t.ExpiresAt, &t.RevokedAt, &t.LastUsedAt, &t.RateLimitPerMinute); err != nil {
			return nil, err
		}
		if permissionGroupID != "" {
			t.PermissionGroupID = &permissionGroupID
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// RotateAPIToken replaces an active, non-expired token's hash/prefix in place
// so the previous plaintext stops authenticating immediately.
func (p *Postgres) RotateAPIToken(ctx context.Context, tokenID, tenantID, newHash, newPrefix string) (*APIToken, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	var t APIToken
	var permissionGroupID string
	err := p.pool.QueryRow(ctx, `UPDATE api_tokens
SET token_hash=$3, token_prefix=$4, last_used_at=NULL
WHERE token_id=$1 AND tenant_id=$2 AND revoked_at IS NULL
  AND (expires_at IS NULL OR expires_at > now())
RETURNING token_id, name, token_prefix, token_hash, role, tenant_id, COALESCE(permission_group_id::text,''), created_by, created_at, expires_at, revoked_at, last_used_at, rate_limit_per_minute`,
		tokenID, tenantID, newHash, newPrefix).Scan(
		&t.TokenID, &t.Name, &t.Prefix, &t.TokenHash, &t.Role, &t.TenantID, &permissionGroupID,
		&t.CreatedBy, &t.CreatedAt, &t.ExpiresAt, &t.RevokedAt, &t.LastUsedAt, &t.RateLimitPerMinute)
	if err != nil {
		return nil, err
	}
	if permissionGroupID != "" {
		t.PermissionGroupID = &permissionGroupID
	}
	return &t, nil
}

func (p *Postgres) RevokeAPIToken(ctx context.Context, tokenID, tenantID string) (bool, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	tag, err := p.pool.Exec(ctx, `UPDATE api_tokens SET revoked_at=now() WHERE token_id=$1 AND tenant_id=$2 AND revoked_at IS NULL`, tokenID, tenantID)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

// UpdateAPITokenRateLimit updates the per-minute request quota for an active
// (non-revoked) token in the caller tenant. 0 disables the per-token limit.
func (p *Postgres) UpdateAPITokenRateLimit(ctx context.Context, tenantID, tokenID string, limit int) (*APIToken, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	var t APIToken
	var permissionGroupID string
	err := p.pool.QueryRow(ctx, `UPDATE api_tokens
SET rate_limit_per_minute=$3
WHERE token_id=$1 AND tenant_id=$2 AND revoked_at IS NULL
RETURNING token_id, name, token_prefix, token_hash, role, tenant_id, COALESCE(permission_group_id::text,''), created_by, created_at, expires_at, revoked_at, last_used_at, rate_limit_per_minute`,
		tokenID, tenantID, limit).Scan(
		&t.TokenID, &t.Name, &t.Prefix, &t.TokenHash, &t.Role, &t.TenantID, &permissionGroupID,
		&t.CreatedBy, &t.CreatedAt, &t.ExpiresAt, &t.RevokedAt, &t.LastUsedAt, &t.RateLimitPerMinute)
	if err != nil {
		return nil, err
	}
	if permissionGroupID != "" {
		t.PermissionGroupID = &permissionGroupID
	}
	return &t, nil
}

func (p *Postgres) TouchAPIToken(ctx context.Context, tokenID string) error {
	_, err := p.pool.Exec(ctx, `UPDATE api_tokens SET last_used_at=now() WHERE token_id=$1`, tokenID)
	return err
}

// CountAPITokensForTenant counts non-revoked API tokens for quota checks.
func (p *Postgres) CountAPITokensForTenant(ctx context.Context, tenantID string) (int, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	var n int
	err := p.pool.QueryRow(ctx, `SELECT count(*) FROM api_tokens WHERE tenant_id=$1 AND revoked_at IS NULL`, tenantID).Scan(&n)
	return n, err
}

// CountAPITokensWithPermissionGroup counts active (non-revoked) tokens assigned to a group.
func (p *Postgres) CountAPITokensWithPermissionGroup(ctx context.Context, tenantID, groupID string) (int, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	var n int
	err := p.pool.QueryRow(ctx, `SELECT count(*) FROM api_tokens
WHERE tenant_id=$1 AND permission_group_id::text=$2 AND revoked_at IS NULL`, tenantID, groupID).Scan(&n)
	return n, err
}

// CountLocalUsersForTenant counts local users for quota checks.
func (p *Postgres) CountLocalUsersForTenant(ctx context.Context, tenantID string) (int, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	var n int
	err := p.pool.QueryRow(ctx, `SELECT count(*) FROM local_users WHERE tenant_id=$1`, tenantID).Scan(&n)
	return n, err
}

// GetTenantSettings returns the tenant's branding/quota settings, returning
// defaults when the tenant has not customized them.
func (p *Postgres) GetTenantSettings(ctx context.Context, tenantID string) (*TenantSettings, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	s := DefaultTenantSettings(tenantID)
	var updatedBy string
	var updatedAt time.Time
	err := p.pool.QueryRow(ctx, `SELECT display_name, primary_color, support_email, support_url,
  max_api_tokens, max_local_users, api_rate_limit_per_minute, legal_hold, legal_hold_reason, data_region, consent_llm_processing,
  consent_binary_analysis, consent_memory_scraping, enforce_maintenance_windows, require_change_ticket,
  updated_by, updated_at
FROM tenant_settings WHERE tenant_id=$1`, tenantID).Scan(
		&s.DisplayName, &s.PrimaryColor, &s.SupportEmail, &s.SupportURL,
		&s.MaxAPITokens, &s.MaxLocalUsers, &s.APIRateLimitPerMinute, &s.LegalHold, &s.LegalHoldReason,
		&s.DataRegion, &s.ConsentLLMProcessing, &s.ConsentBinaryAnalysis, &s.ConsentMemoryScraping,
		&s.EnforceMaintenanceWindows, &s.RequireChangeTicket, &updatedBy, &updatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	s.UpdatedBy = updatedBy
	s.UpdatedAt = updatedAt
	return s, nil
}

// UpsertTenantSettings creates or updates tenant settings.
func (p *Postgres) UpsertTenantSettings(ctx context.Context, tenantID string, s *TenantSettings, updatedBy string) error {
	if tenantID == "" {
		tenantID = "default"
	}
	if s.PrimaryColor == "" {
		s.PrimaryColor = "#11845b"
	}
	err := p.pool.QueryRow(ctx, `INSERT INTO tenant_settings
(tenant_id, display_name, primary_color, support_email, support_url, max_api_tokens, max_local_users, api_rate_limit_per_minute,
 legal_hold, legal_hold_reason, data_region, consent_llm_processing, consent_binary_analysis,
 consent_memory_scraping, enforce_maintenance_windows, require_change_ticket, updated_by, updated_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,now())
ON CONFLICT (tenant_id) DO UPDATE SET
  display_name=EXCLUDED.display_name,
  primary_color=EXCLUDED.primary_color,
  support_email=EXCLUDED.support_email,
  support_url=EXCLUDED.support_url,
  max_api_tokens=EXCLUDED.max_api_tokens,
  max_local_users=EXCLUDED.max_local_users,
  api_rate_limit_per_minute=EXCLUDED.api_rate_limit_per_minute,
  legal_hold=EXCLUDED.legal_hold,
  legal_hold_reason=EXCLUDED.legal_hold_reason,
  data_region=EXCLUDED.data_region,
  consent_llm_processing=EXCLUDED.consent_llm_processing,
  consent_binary_analysis=EXCLUDED.consent_binary_analysis,
  consent_memory_scraping=EXCLUDED.consent_memory_scraping,
  enforce_maintenance_windows=EXCLUDED.enforce_maintenance_windows,
  require_change_ticket=EXCLUDED.require_change_ticket,
  updated_by=EXCLUDED.updated_by,
  updated_at=now()
RETURNING updated_at`,
		tenantID, s.DisplayName, s.PrimaryColor, s.SupportEmail, s.SupportURL,
		s.MaxAPITokens, s.MaxLocalUsers, s.APIRateLimitPerMinute, s.LegalHold, s.LegalHoldReason,
		s.DataRegion, s.ConsentLLMProcessing, s.ConsentBinaryAnalysis, s.ConsentMemoryScraping,
		s.EnforceMaintenanceWindows, s.RequireChangeTicket, updatedBy).Scan(&s.UpdatedAt)
	if err != nil {
		return err
	}
	s.TenantID = tenantID
	s.UpdatedBy = updatedBy
	return nil
}

// GetTenantPolicyState returns the tenant's active policy binding (pgx.ErrNoRows if unset).
func (p *Postgres) GetTenantPolicyState(ctx context.Context, tenantID string) (*TenantPolicyState, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	var s TenantPolicyState
	err := p.pool.QueryRow(ctx, `SELECT tenant_id, active_version, scheduled_version, scheduled_effective_at, scheduled_updated_by, updated_by, updated_at
FROM tenant_policy_state WHERE tenant_id=$1`, tenantID).
		Scan(&s.TenantID, &s.ActiveVersion, &s.ScheduledVersion, &s.ScheduledEffectiveAt, &s.ScheduledBy, &s.UpdatedBy, &s.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &s, nil
}

func (p *Postgres) SetTenantPolicyState(ctx context.Context, tenantID, activeVersion, updatedBy string) error {
	if tenantID == "" {
		tenantID = "default"
	}
	_, err := p.pool.Exec(ctx, `INSERT INTO tenant_policy_state (tenant_id, active_version, updated_by, updated_at, scheduled_version, scheduled_effective_at, scheduled_updated_by)
VALUES ($1, $2, $3, now(), '', NULL, '')
ON CONFLICT (tenant_id) DO UPDATE SET
  active_version=EXCLUDED.active_version,
  updated_by=EXCLUDED.updated_by,
  updated_at=now(),
  scheduled_version='',
  scheduled_effective_at=NULL,
  scheduled_updated_by=''`,
		tenantID, activeVersion, updatedBy)
	return err
}

func (p *Postgres) SetTenantPolicySchedule(ctx context.Context, tenantID, version string, effectiveAt time.Time, updatedBy string) error {
	if tenantID == "" {
		tenantID = "default"
	}
	if _, err := p.pool.Exec(ctx, `INSERT INTO tenant_policy_state
(tenant_id, active_version, updated_by, updated_at, scheduled_version, scheduled_effective_at, scheduled_updated_by)
VALUES ($1, '', $4, now(), $2, $3, $4)
ON CONFLICT (tenant_id) DO UPDATE SET
  scheduled_version=EXCLUDED.scheduled_version,
  scheduled_effective_at=EXCLUDED.scheduled_effective_at,
  scheduled_updated_by=EXCLUDED.scheduled_updated_by,
  updated_at=now()`,
		tenantID, version, effectiveAt, updatedBy); err != nil {
		return err
	}
	return nil
}

// ApplyDueTenantPolicySchedules atomically promotes due scheduled policy
// activations (FOR UPDATE SKIP LOCKED across replicas) and clears the schedule.
func (p *Postgres) ApplyDueTenantPolicySchedules(ctx context.Context, now time.Time) ([]TenantPolicyState, error) {
	rows, err := p.pool.Query(ctx, `WITH due AS (
  SELECT tenant_id FROM tenant_policy_state
  WHERE scheduled_version <> '' AND scheduled_effective_at IS NOT NULL AND scheduled_effective_at <= $1
  ORDER BY scheduled_effective_at ASC
  FOR UPDATE SKIP LOCKED
  LIMIT 100
)
UPDATE tenant_policy_state s
SET active_version=s.scheduled_version,
    updated_by=CASE WHEN s.scheduled_updated_by <> '' THEN s.scheduled_updated_by ELSE s.updated_by END,
    updated_at=now(),
    scheduled_version='',
    scheduled_effective_at=NULL,
    scheduled_updated_by=''
FROM due
WHERE s.tenant_id=due.tenant_id
RETURNING s.tenant_id, s.active_version, s.updated_by, s.updated_at`, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TenantPolicyState
	for rows.Next() {
		var s TenantPolicyState
		if err := rows.Scan(&s.TenantID, &s.ActiveVersion, &s.UpdatedBy, &s.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func (p *Postgres) ListTenantPolicyProfiles(ctx context.Context, tenantID string) ([]TenantPolicyProfile, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	rows, err := p.pool.Query(ctx, `SELECT tenant_id, version, profile_json, updated_by, updated_at FROM tenant_policy_profiles WHERE tenant_id=$1 ORDER BY version`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TenantPolicyProfile{}
	for rows.Next() {
		var tp TenantPolicyProfile
		if err := rows.Scan(&tp.TenantID, &tp.Version, &tp.ProfileJSON, &tp.UpdatedBy, &tp.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, tp)
	}
	return out, rows.Err()
}

func (p *Postgres) GetTenantPolicyProfile(ctx context.Context, tenantID, version string) (*TenantPolicyProfile, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	var tp TenantPolicyProfile
	err := p.pool.QueryRow(ctx, `SELECT tenant_id, version, profile_json, updated_by, updated_at FROM tenant_policy_profiles WHERE tenant_id=$1 AND version=$2`, tenantID, version).
		Scan(&tp.TenantID, &tp.Version, &tp.ProfileJSON, &tp.UpdatedBy, &tp.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &tp, nil
}

func (p *Postgres) UpsertTenantPolicyProfile(ctx context.Context, tenantID, version, profileJSON, updatedBy string) error {
	if tenantID == "" {
		tenantID = "default"
	}
	_, err := p.pool.Exec(ctx, `INSERT INTO tenant_policy_profiles (tenant_id, version, profile_json, updated_by, updated_at)
VALUES ($1, $2, $3, $4, now())
ON CONFLICT (tenant_id, version) DO UPDATE SET profile_json=EXCLUDED.profile_json, updated_by=EXCLUDED.updated_by, updated_at=now()`,
		tenantID, version, profileJSON, updatedBy)
	return err
}

// SaveTenantPolicyProfileRevision atomically updates the tenant profile and
// appends an immutable revision snapshot. action is create/update/import/rollback.
func (p *Postgres) SaveTenantPolicyProfileRevision(ctx context.Context, tenantID, version, profileJSON, updatedBy, action string) error {
	if tenantID == "" {
		tenantID = "default"
	}
	if action == "" {
		action = "update"
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `INSERT INTO tenant_policy_profiles (tenant_id, version, profile_json, updated_by, updated_at)
VALUES ($1, $2, $3, $4, now())
ON CONFLICT (tenant_id, version) DO UPDATE SET profile_json=EXCLUDED.profile_json, updated_by=EXCLUDED.updated_by, updated_at=now()`,
		tenantID, version, profileJSON, updatedBy); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO tenant_policy_revisions (tenant_id, version, action, profile_json, changed_by)
VALUES ($1, $2, $3, $4, $5)`, tenantID, version, action, profileJSON, updatedBy); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// ListTenantPolicyRevisions returns newest-first revision metadata and snapshots
// for one tenant profile version (bounded to the newest 200 snapshots).
func (p *Postgres) ListTenantPolicyRevisions(ctx context.Context, tenantID, version string) ([]TenantPolicyRevision, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	rows, err := p.pool.Query(ctx, `SELECT revision_id, tenant_id, version, action, profile_json, changed_by, created_at
FROM tenant_policy_revisions WHERE tenant_id=$1 AND version=$2
ORDER BY revision_id DESC LIMIT 200`, tenantID, version)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TenantPolicyRevision{}
	for rows.Next() {
		var r TenantPolicyRevision
		if err := rows.Scan(&r.RevisionID, &r.TenantID, &r.Version, &r.Action, &r.ProfileJSON, &r.ChangedBy, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// GetTenantPolicyRevision returns one tenant-scoped policy snapshot.
func (p *Postgres) GetTenantPolicyRevision(ctx context.Context, tenantID, version string, revisionID int64) (*TenantPolicyRevision, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	var r TenantPolicyRevision
	err := p.pool.QueryRow(ctx, `SELECT revision_id, tenant_id, version, action, profile_json, changed_by, created_at
FROM tenant_policy_revisions WHERE tenant_id=$1 AND version=$2 AND revision_id=$3`, tenantID, version, revisionID).
		Scan(&r.RevisionID, &r.TenantID, &r.Version, &r.Action, &r.ProfileJSON, &r.ChangedBy, &r.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &r, nil
}

// LatestTelemetryForTenant returns the newest telemetry payload per active
// (non-decommissioned) tenant asset, capped at limit (+1 allowed by callers to
// detect truncation). It backs policy dry-run impact previews.
func (p *Postgres) LatestTelemetryForTenant(ctx context.Context, tenantID string, limit int) ([]*pb.CbomTelemetryPayload, error) {
	if limit <= 0 {
		limit = 500
	}
	if limit > 5000 {
		limit = 5000
	}
	if tenantID == "" {
		tenantID = "default"
	}
	rows, err := p.pool.Query(ctx, `
SELECT payload FROM (
  SELECT DISTINCT ON (tp.host_uuid) tp.payload, tp.received_at
  FROM telemetry_payloads tp
  JOIN assets a ON a.host_uuid = tp.host_uuid
  WHERE a.tenant_id = $1
    AND a.host_uuid NOT IN (SELECT host_uuid FROM asset_metadata WHERE lifecycle_status='decommissioned')
  ORDER BY tp.host_uuid, tp.received_at DESC
) latest
ORDER BY received_at DESC
LIMIT $2`, tenantID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]*pb.CbomTelemetryPayload, 0)
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		var payload pb.CbomTelemetryPayload
		if err := json.Unmarshal(raw, &payload); err != nil {
			continue
		}
		out = append(out, &payload)
	}
	return out, rows.Err()
}

func (p *Postgres) DeleteTenantPolicyProfile(ctx context.Context, tenantID, version string) error {
	if tenantID == "" {
		tenantID = "default"
	}
	_, err := p.pool.Exec(ctx, `DELETE FROM tenant_policy_profiles WHERE tenant_id=$1 AND version=$2`, tenantID, version)
	return err
}

// GetTenantLLMConfig returns the tenant's LLM configuration (pgx.ErrNoRows if unset).
func (p *Postgres) GetTenantLLMConfig(ctx context.Context, tenantID string) (*TenantLLMConfig, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	var c TenantLLMConfig
	err := p.pool.QueryRow(ctx, `SELECT tenant_id, enabled, capability_mode, base_url, api_key_ciphertext,
  model_analysis, model_remediation, max_requests_per_minute, max_tokens_per_request,
  max_tokens_per_day, max_tokens_per_user_per_day, input_cost_per_million_usd, output_cost_per_million_usd,
  max_cost_usd_per_day, max_cost_usd_per_user_per_day, air_gapped, provider_region, timeout_seconds, updated_by, updated_at
FROM tenant_llm_configs WHERE tenant_id=$1`, tenantID).Scan(
		&c.TenantID, &c.Enabled, &c.CapabilityMode, &c.BaseURL, &c.APIKeyCiphertext,
		&c.ModelAnalysis, &c.ModelRemediation, &c.MaxRequestsPerMinute, &c.MaxTokensPerRequest,
		&c.MaxTokensPerDay, &c.MaxTokensPerUserPerDay, &c.InputCostPerMillionUSD, &c.OutputCostPerMillionUSD,
		&c.MaxCostUSDPerDay, &c.MaxCostUSDPerUserPerDay, &c.AirGapped, &c.ProviderRegion, &c.TimeoutSeconds, &c.UpdatedBy, &c.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// UpsertTenantLLMConfig stores a tenant LLM configuration.
func (p *Postgres) UpsertTenantLLMConfig(ctx context.Context, tenantID string, c *TenantLLMConfig, updatedBy string) error {
	if tenantID == "" {
		tenantID = "default"
	}
	_, err := p.pool.Exec(ctx, `INSERT INTO tenant_llm_configs
(tenant_id, enabled, capability_mode, base_url, api_key_ciphertext, model_analysis, model_remediation,
 max_requests_per_minute, max_tokens_per_request, max_tokens_per_day, max_tokens_per_user_per_day,
 input_cost_per_million_usd, output_cost_per_million_usd, max_cost_usd_per_day, max_cost_usd_per_user_per_day,
 air_gapped, provider_region, timeout_seconds, updated_by, updated_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,now())
ON CONFLICT (tenant_id) DO UPDATE SET
  enabled=EXCLUDED.enabled, capability_mode=EXCLUDED.capability_mode, base_url=EXCLUDED.base_url,
  api_key_ciphertext=EXCLUDED.api_key_ciphertext, model_analysis=EXCLUDED.model_analysis,
  model_remediation=EXCLUDED.model_remediation, max_requests_per_minute=EXCLUDED.max_requests_per_minute,
  max_tokens_per_request=EXCLUDED.max_tokens_per_request, max_tokens_per_day=EXCLUDED.max_tokens_per_day,
  max_tokens_per_user_per_day=EXCLUDED.max_tokens_per_user_per_day,
  input_cost_per_million_usd=EXCLUDED.input_cost_per_million_usd,
  output_cost_per_million_usd=EXCLUDED.output_cost_per_million_usd,
  max_cost_usd_per_day=EXCLUDED.max_cost_usd_per_day,
  max_cost_usd_per_user_per_day=EXCLUDED.max_cost_usd_per_user_per_day,
  air_gapped=EXCLUDED.air_gapped, provider_region=EXCLUDED.provider_region,
  timeout_seconds=EXCLUDED.timeout_seconds,
  updated_by=EXCLUDED.updated_by, updated_at=now()`,
		tenantID, c.Enabled, c.CapabilityMode, c.BaseURL, c.APIKeyCiphertext,
		c.ModelAnalysis, c.ModelRemediation, c.MaxRequestsPerMinute, c.MaxTokensPerRequest,
		c.MaxTokensPerDay, c.MaxTokensPerUserPerDay, c.InputCostPerMillionUSD, c.OutputCostPerMillionUSD,
		c.MaxCostUSDPerDay, c.MaxCostUSDPerUserPerDay, c.AirGapped, c.ProviderRegion, c.TimeoutSeconds, updatedBy)
	return err
}

// DeleteTenantLLMConfig removes a tenant LLM override (falls back to env config).
func (p *Postgres) DeleteTenantLLMConfig(ctx context.Context, tenantID string) error {
	if tenantID == "" {
		tenantID = "default"
	}
	_, err := p.pool.Exec(ctx, `DELETE FROM tenant_llm_configs WHERE tenant_id=$1`, tenantID)
	return err
}

// CreateAgentEnrollmentToken persists a hashed one-time enrollment token.
func (p *Postgres) CreateAgentEnrollmentToken(ctx context.Context, t *AgentEnrollmentToken) error {
	if t.TokenID == "" || t.TokenHash == "" {
		return fmt.Errorf("token_id and token_hash are required")
	}
	if t.TenantID == "" {
		t.TenantID = "default"
	}
	_, err := p.pool.Exec(ctx, `INSERT INTO agent_enrollment_tokens
(token_id, token_hash, tenant_id, label, host_uuid, created_by, expires_at)
VALUES ($1,$2,$3,$4,$5,$6,$7)`,
		t.TokenID, t.TokenHash, t.TenantID, t.Label, t.HostUUID, t.CreatedBy, t.ExpiresAt)
	return err
}

// ListAgentEnrollmentTokens returns tokens ordered by newest first (hashes omitted).
func (p *Postgres) ListAgentEnrollmentTokens(ctx context.Context) ([]AgentEnrollmentToken, error) {
	rows, err := p.pool.Query(ctx, `SELECT token_id, tenant_id, label, host_uuid, created_by, created_at, expires_at, used_at, used_by_agent_id, revoked_at
FROM agent_enrollment_tokens ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AgentEnrollmentToken
	for rows.Next() {
		var t AgentEnrollmentToken
		if err := rows.Scan(&t.TokenID, &t.TenantID, &t.Label, &t.HostUUID, &t.CreatedBy, &t.CreatedAt, &t.ExpiresAt, &t.UsedAt, &t.UsedByAgentID, &t.RevokedAt); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// RevokeAgentEnrollmentToken revokes an unused token.
func (p *Postgres) RevokeAgentEnrollmentToken(ctx context.Context, tokenID string) error {
	tag, err := p.pool.Exec(ctx, `UPDATE agent_enrollment_tokens SET revoked_at=now() WHERE token_id=$1 AND revoked_at IS NULL AND used_at IS NULL`, tokenID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return pgx.ErrNoRows
	}
	return nil
}

// ListAgentEnrollmentTokensForTenant returns tenant-scoped enrollment tokens
// ordered by newest first (hashes omitted).
func (p *Postgres) ListAgentEnrollmentTokensForTenant(ctx context.Context, tenantID string) ([]AgentEnrollmentToken, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	rows, err := p.pool.Query(ctx, `SELECT token_id, tenant_id, label, host_uuid, created_by, created_at, expires_at, used_at, used_by_agent_id, revoked_at
FROM agent_enrollment_tokens WHERE tenant_id=$1 ORDER BY created_at DESC`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AgentEnrollmentToken{}
	for rows.Next() {
		var t AgentEnrollmentToken
		if err := rows.Scan(&t.TokenID, &t.TenantID, &t.Label, &t.HostUUID, &t.CreatedBy, &t.CreatedAt, &t.ExpiresAt, &t.UsedAt, &t.UsedByAgentID, &t.RevokedAt); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// RevokeAgentEnrollmentTokenForTenant revokes an unused token only when it
// belongs to tenantID; returns pgx.ErrNoRows otherwise.
func (p *Postgres) RevokeAgentEnrollmentTokenForTenant(ctx context.Context, tokenID, tenantID string) error {
	if tenantID == "" {
		tenantID = "default"
	}
	tag, err := p.pool.Exec(ctx, `UPDATE agent_enrollment_tokens SET revoked_at=now()
WHERE token_id=$1 AND tenant_id=$2 AND revoked_at IS NULL AND used_at IS NULL`, tokenID, tenantID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return pgx.ErrNoRows
	}
	return nil
}

// RedeemAgentEnrollmentToken atomically consumes a valid token (unused,
// unrevoked, unexpired, host binding compatible) and enrolls the derived
// per-agent credential using the token's tenant/label/creator. Returns
// pgx.ErrNoRows when the token is unknown, expired, revoked, reused, or bound
// to a different host so callers return a generic error.
func (p *Postgres) RedeemAgentEnrollmentToken(ctx context.Context, tokenHash, hostUUID, agentID, fallbackLabel string) (*AgentEnrollmentToken, error) {
	if hostUUID == "" || agentID == "" {
		return nil, fmt.Errorf("host_uuid and agent_id are required")
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)

	var t AgentEnrollmentToken
	err = tx.QueryRow(ctx, `UPDATE agent_enrollment_tokens
SET used_at=now(), used_by_agent_id=$2
WHERE token_hash=$1 AND used_at IS NULL AND revoked_at IS NULL AND expires_at > now()
  AND (host_uuid = '' OR host_uuid = $3)
RETURNING token_id, token_hash, tenant_id, label, host_uuid, created_by, created_at, expires_at`,
		tokenHash, agentID, hostUUID).Scan(&t.TokenID, &t.TokenHash, &t.TenantID, &t.Label, &t.HostUUID, &t.CreatedBy, &t.CreatedAt, &t.ExpiresAt)
	if err != nil {
		return nil, err
	}
	label := t.Label
	if label == "" {
		label = fallbackLabel
	}
	if _, err := tx.Exec(ctx, `INSERT INTO agent_credentials (agent_id, host_uuid, key_mode, status, label, tenant_id, enrolled_by)
VALUES ($1, $2, 'derived', 'active', $3, $4, $5)`,
		agentID, hostUUID, label, t.TenantID, "enrollment-token:"+t.CreatedBy); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return &t, nil
}

// CreateComplianceException persists a new compliance exception (WP-017).
func (p *Postgres) CreateComplianceException(ctx context.Context, e *ComplianceException) error {
	if e.Status == "" {
		e.Status = "active"
	}
	if e.TenantID == "" {
		e.TenantID = "default"
	}
	_, err := p.pool.Exec(ctx,
		`INSERT INTO compliance_exceptions (exception_id, tenant_id, rule_id, asset_ref, reason, requested_by, approved_by, status, expires_at)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		e.ExceptionID, e.TenantID, e.RuleID, e.AssetRef, e.Reason, e.RequestedBy, e.ApprovedBy, e.Status, e.ExpiresAt)
	return err
}

// ListComplianceExceptions returns all compliance exceptions, newest first.
func (p *Postgres) ListComplianceExceptions(ctx context.Context) ([]ComplianceException, error) {
	rows, err := p.pool.Query(ctx,
		`SELECT exception_id, tenant_id, rule_id, COALESCE(asset_ref,''), reason, requested_by, approved_by, status, created_at, expires_at
		   FROM compliance_exceptions ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ComplianceException
	for rows.Next() {
		var e ComplianceException
		if err := rows.Scan(&e.ExceptionID, &e.TenantID, &e.RuleID, &e.AssetRef, &e.Reason, &e.RequestedBy, &e.ApprovedBy, &e.Status, &e.CreatedAt, &e.ExpiresAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// RevokeComplianceException marks an exception revoked (it no longer suppresses compliance).
func (p *Postgres) RevokeComplianceException(ctx context.Context, exceptionID string) error {
	_, err := p.pool.Exec(ctx, `UPDATE compliance_exceptions SET status='revoked' WHERE exception_id = $1`, exceptionID)
	return err
}

// ListComplianceExceptionsTenant returns compliance exceptions for one tenant.
func (p *Postgres) ListComplianceExceptionsTenant(ctx context.Context, tenantID string) ([]ComplianceException, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	rows, err := p.pool.Query(ctx,
		`SELECT exception_id, tenant_id, rule_id, COALESCE(asset_ref,''), reason, requested_by, approved_by, status, created_at, expires_at
		   FROM compliance_exceptions WHERE tenant_id=$1 ORDER BY created_at DESC`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ComplianceException
	for rows.Next() {
		var e ComplianceException
		if err := rows.Scan(&e.ExceptionID, &e.TenantID, &e.RuleID, &e.AssetRef, &e.Reason, &e.RequestedBy, &e.ApprovedBy, &e.Status, &e.CreatedAt, &e.ExpiresAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// GetComplianceException loads one tenant-owned exception, returning pgx.ErrNoRows
// when it does not exist or belongs to another tenant.
func (p *Postgres) GetComplianceException(ctx context.Context, tenantID, exceptionID string) (*ComplianceException, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	var e ComplianceException
	err := p.pool.QueryRow(ctx,
		`SELECT exception_id, tenant_id, rule_id, COALESCE(asset_ref,''), reason, requested_by, approved_by, status, created_at, expires_at
		   FROM compliance_exceptions WHERE exception_id=$1 AND tenant_id=$2`, exceptionID, tenantID).
		Scan(&e.ExceptionID, &e.TenantID, &e.RuleID, &e.AssetRef, &e.Reason, &e.RequestedBy, &e.ApprovedBy, &e.Status, &e.CreatedAt, &e.ExpiresAt)
	if err != nil {
		return nil, err
	}
	return &e, nil
}

// ApproveComplianceException transitions a pending tenant exception to active
// and records the approving admin. Returns pgx.ErrNoRows when not found/tenant-mismatched.
func (p *Postgres) ApproveComplianceException(ctx context.Context, exceptionID, approver, tenantID string) error {
	if tenantID == "" {
		tenantID = "default"
	}
	tag, err := p.pool.Exec(ctx, `UPDATE compliance_exceptions SET status='active', approved_by=$3
WHERE exception_id=$1 AND tenant_id=$2 AND status='pending'`, exceptionID, tenantID, approver)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return pgx.ErrNoRows
	}
	return nil
}

// RejectComplianceException transitions a pending tenant exception to rejected.
func (p *Postgres) RejectComplianceException(ctx context.Context, exceptionID, approver, tenantID string) error {
	if tenantID == "" {
		tenantID = "default"
	}
	tag, err := p.pool.Exec(ctx, `UPDATE compliance_exceptions SET status='rejected', approved_by=$3
WHERE exception_id=$1 AND tenant_id=$2 AND status='pending'`, exceptionID, tenantID, approver)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return pgx.ErrNoRows
	}
	return nil
}

// RevokeComplianceExceptionTenant marks a tenant-owned exception revoked.
func (p *Postgres) RevokeComplianceExceptionTenant(ctx context.Context, exceptionID, tenantID string) error {
	if tenantID == "" {
		tenantID = "default"
	}
	_, err := p.pool.Exec(ctx, `UPDATE compliance_exceptions SET status='revoked' WHERE exception_id=$1 AND tenant_id=$2`, exceptionID, tenantID)
	return err
}

// CreateTenant inserts a tenant (idempotent on tenant_id) for WP-020 multi-tenancy.
func (p *Postgres) CreateTenant(ctx context.Context, t *Tenant) error {
	if t.Status == "" {
		t.Status = "active"
	}
	_, err := p.pool.Exec(ctx,
		`INSERT INTO tenants (tenant_id, name, status) VALUES ($1,$2,$3)
		 ON CONFLICT (tenant_id) DO UPDATE SET name=EXCLUDED.name, status=EXCLUDED.status`,
		t.TenantID, t.Name, t.Status)
	return err
}

// GetTenant returns one tenant record (pgx.ErrNoRows when missing).
func (p *Postgres) GetTenant(ctx context.Context, tenantID string) (*Tenant, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	var t Tenant
	err := p.pool.QueryRow(ctx, `SELECT tenant_id, name, status, created_at FROM tenants WHERE tenant_id=$1`, tenantID).
		Scan(&t.TenantID, &t.Name, &t.Status, &t.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &t, nil
}

// SetTenantStatus updates a tenant's lifecycle status and returns the row
// (pgx.ErrNoRows when the tenant does not exist).
func (p *Postgres) SetTenantStatus(ctx context.Context, tenantID, status string) (*Tenant, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	var t Tenant
	err := p.pool.QueryRow(ctx, `UPDATE tenants SET status=$2 WHERE tenant_id=$1
RETURNING tenant_id, name, status, created_at`, tenantID, status).
		Scan(&t.TenantID, &t.Name, &t.Status, &t.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &t, nil
}

// TenantBlocked reports whether a tenant is archived or purged (access to the
// normal API should be denied). Unknown tenants are not blocked here.
func (p *Postgres) TenantBlocked(ctx context.Context, tenantID string) (bool, error) {
	if tenantID == "" || tenantID == "default" {
		return false, nil
	}
	var status string
	err := p.pool.QueryRow(ctx, `SELECT status FROM tenants WHERE tenant_id=$1`, tenantID).Scan(&status)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return status == "archived" || status == "purged", nil
}

// ListTenants returns all tenants, newest first.
// SearchHit is one tenant-scoped global search result.
type SearchHit struct {
	Type            string     `json:"type"`
	ID              string     `json:"id"`
	Title           string     `json:"title"`
	Subtitle        string     `json:"subtitle,omitempty"`
	HostUUID        string     `json:"host_uuid,omitempty"`
	Hostname        string     `json:"hostname,omitempty"`
	Severity        int        `json:"severity,omitempty"`
	Status          string     `json:"status,omitempty"`
	LifecycleStatus string     `json:"lifecycle_status,omitempty"`
	Tags            []string   `json:"tags,omitempty"`
	NotAfter        *time.Time `json:"not_after,omitempty"`
}

// SearchResults groups tenant-scoped search hits by resource type.
type SearchResults struct {
	Query        string      `json:"query"`
	Limit        int         `json:"limit"`
	Assets       []SearchHit `json:"assets"`
	Findings     []SearchHit `json:"findings"`
	Components   []SearchHit `json:"components"`
	Certificates []SearchHit `json:"certificates"`
	Total        int         `json:"total"`
}

func likeContains(q string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return "%" + r.Replace(q) + "%"
}

// SearchTenant searches tenant assets (including lifecycle metadata owner/
// service/tags), findings, latest-scan components and TLS certificates using
// case-insensitive substring matching, capped at limit hits per category.
func (p *Postgres) SearchTenant(ctx context.Context, tenantID, query string, limit int) (*SearchResults, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	if limit <= 0 || limit > 50 {
		limit = 20
	}
	pattern := likeContains(query)
	out := &SearchResults{
		Query: query, Limit: limit,
		Assets: []SearchHit{}, Findings: []SearchHit{},
		Components: []SearchHit{}, Certificates: []SearchHit{},
	}
	// Assets (with metadata owner/business service/tags).
	rows, err := p.pool.Query(ctx, `SELECT a.host_uuid, a.hostname, a.os_name, a.os_version, a.observed_ip,
  COALESCE(m.owner,''), COALESCE(m.business_service,''), COALESCE(m.lifecycle_status,'active'),
  COALESCE(m.tags, '{}'::text[])
FROM assets a LEFT JOIN asset_metadata m ON m.host_uuid = a.host_uuid
WHERE a.tenant_id=$1 AND (
  a.hostname ILIKE $2 OR a.host_uuid ILIKE $2 OR
  a.os_name ILIKE $2 OR a.os_version ILIKE $2 OR
  a.observed_ip ILIKE $2 OR a.dns_name ILIKE $2 OR
  COALESCE(m.owner,'') ILIKE $2 OR
  COALESCE(m.business_service,'') ILIKE $2 OR
  EXISTS (SELECT 1 FROM unnest(COALESCE(m.tags, '{}'::text[])) tag WHERE tag ILIKE $2)
)
ORDER BY a.hostname, a.host_uuid LIMIT $3`, tenantID, pattern, limit)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var h SearchHit
		var osName, osVer, ip, owner, service string
		if err := rows.Scan(&h.ID, &h.Title, &osName, &osVer, &ip, &owner, &service, &h.LifecycleStatus, &h.Tags); err != nil {
			rows.Close()
			return nil, err
		}
		h.Type = "asset"
		h.HostUUID = h.ID
		h.Hostname = h.Title
		h.Subtitle = strings.TrimSpace(osName + " " + osVer + " " + ip + " " + owner + " " + service)
		out.Assets = append(out.Assets, h)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	// Findings.
	rows, err = p.pool.Query(ctx, `SELECT cf.finding_id, cf.title, cf.severity, COALESCE(cf.status,'open'),
  cf.algorithm, cf.asset_ref, cf.host_uuid, a.hostname
FROM crypto_findings cf JOIN assets a ON a.host_uuid = cf.host_uuid
WHERE a.tenant_id=$1 AND (
  cf.title ILIKE $2 OR cf.description ILIKE $2 OR
  cf.algorithm ILIKE $2 OR cf.asset_ref ILIKE $2 OR
  cf.policy_rule_id ILIKE $2 OR cf.host_uuid ILIKE $2 OR
  cf.migration_profile ILIKE $2
)
ORDER BY cf.severity DESC, cf.created_at DESC LIMIT $3`, tenantID, pattern, limit)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var h SearchHit
		var algorithm, assetRef string
		if err := rows.Scan(&h.ID, &h.Title, &h.Severity, &h.Status, &algorithm, &assetRef, &h.HostUUID, &h.Hostname); err != nil {
			rows.Close()
			return nil, err
		}
		h.Type = "finding"
		h.Subtitle = strings.TrimSpace(algorithm + " " + assetRef)
		out.Findings = append(out.Findings, h)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	// Components from each host's latest scan.
	rows, err = p.pool.Query(ctx, `SELECT sc.bom_ref, sc.name, sc.version, sc.component_type, sc.language,
  sc.host_uuid, a.hostname
FROM scan_components sc JOIN assets a ON a.host_uuid = sc.host_uuid
WHERE a.tenant_id=$1 AND sc.scan_id IN (
  SELECT DISTINCT ON (host_uuid) scan_id FROM scan_runs ORDER BY host_uuid, scan_finished DESC
) AND (
  sc.name ILIKE $2 OR sc.version ILIKE $2 OR
  sc.component_type ILIKE $2 OR sc.file_path ILIKE $2 OR
  sc.bom_ref ILIKE $2
)
ORDER BY sc.name, sc.version LIMIT $3`, tenantID, pattern, limit)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var h SearchHit
		var version, ctype, language string
		if err := rows.Scan(&h.ID, &h.Title, &version, &ctype, &language, &h.HostUUID, &h.Hostname); err != nil {
			rows.Close()
			return nil, err
		}
		h.Type = "component"
		h.Subtitle = strings.TrimSpace(version + " " + ctype + " " + language)
		out.Components = append(out.Components, h)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	// TLS certificates.
	rows, err = p.pool.Query(ctx, `SELECT tc.cert_id, COALESCE(tc.subject, tc.target), tc.issuer, tc.target,
  tc.host_uuid, a.hostname, tc.not_after
FROM tls_certificates tc JOIN assets a ON a.host_uuid = tc.host_uuid
WHERE a.tenant_id=$1 AND (
  tc.subject ILIKE $2 OR tc.issuer ILIKE $2 OR
  tc.target ILIKE $2 OR tc.host_uuid ILIKE $2 OR
  tc.cipher_suite ILIKE $2
)
ORDER BY tc.not_after ASC NULLS LAST LIMIT $3`, tenantID, pattern, limit)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var h SearchHit
		var issuer string
		if err := rows.Scan(&h.ID, &h.Title, &issuer, &h.Subtitle, &h.HostUUID, &h.Hostname, &h.NotAfter); err != nil {
			rows.Close()
			return nil, err
		}
		h.Type = "certificate"
		h.Status = issuer
		out.Certificates = append(out.Certificates, h)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	out.Total = len(out.Assets) + len(out.Findings) + len(out.Components) + len(out.Certificates)
	return out, nil
}

// AssetMetadata holds tenant-scoped inventory/lifecycle attributes for an
// asset: ownership, business service, criticality, free-form tags and
// lifecycle status (active | quarantined | decommissioned). Decommissioned
// assets are excluded from Overview/readiness scoring.
type AssetMetadata struct {
	HostUUID           string    `json:"host_uuid"`
	Hostname           string    `json:"hostname,omitempty"`
	Owner              string    `json:"owner"`
	BusinessService    string    `json:"business_service"`
	Criticality        string    `json:"criticality"`
	Tags               []string  `json:"tags"`
	LifecycleStatus    string    `json:"lifecycle_status"`
	DecommissionReason string    `json:"decommission_reason,omitempty"`
	DepartmentID       string    `json:"department_id,omitempty"`
	UpdatedBy          string    `json:"updated_by,omitempty"`
	UpdatedAt          time.Time `json:"updated_at,omitempty"`
}

// DepartmentAssetCount is the direct asset/finding tally used by the
// organization rollup endpoint (descendants are aggregated in the handler).
type DepartmentAssetCount struct {
	DepartmentID     string `json:"department_id,omitempty"`
	Assets           int64  `json:"assets"`
	OpenFindings     int64  `json:"open_findings"`
	CriticalFindings int64  `json:"critical_findings"`
	HighFindings     int64  `json:"high_findings"`
}

// AssetRegistryEntry is one tenant asset exported/imported by the asset
// registry API: host identity plus its lifecycle metadata.
type AssetRegistryEntry struct {
	HostUUID           string   `json:"host_uuid"`
	Hostname           string   `json:"hostname"`
	OSName             string   `json:"os_name,omitempty"`
	OSVersion          string   `json:"os_version,omitempty"`
	Arch               string   `json:"arch,omitempty"`
	ObservedIP         string   `json:"observed_ip,omitempty"`
	DNSName            string   `json:"dns_name,omitempty"`
	Owner              string   `json:"owner"`
	BusinessService    string   `json:"business_service"`
	Criticality        string   `json:"criticality"`
	Tags               []string `json:"tags"`
	LifecycleStatus    string   `json:"lifecycle_status"`
	DecommissionReason string   `json:"decommission_reason,omitempty"`
	DepartmentID       string   `json:"department_id,omitempty"`
}

// AssetMetadataHistory is one metadata snapshot recorded when metadata is
// updated (action=updated) or removed (action=deleted).
type AssetMetadataHistory struct {
	HistoryID int64         `json:"history_id"`
	HostUUID  string        `json:"host_uuid"`
	Action    string        `json:"action"`
	Snapshot  AssetMetadata `json:"snapshot"`
	ChangedBy string        `json:"changed_by"`
	ChangedAt time.Time     `json:"changed_at"`
}

// DefaultAssetMetadata returns metadata defaults for an asset without a row.
func DefaultAssetMetadata(hostUUID string) *AssetMetadata {
	return &AssetMetadata{
		HostUUID:        hostUUID,
		Criticality:     "medium",
		Tags:            []string{},
		LifecycleStatus: "active",
	}
}

func (p *Postgres) GetAssetMetadata(ctx context.Context, hostUUID string) (*AssetMetadata, error) {
	m := DefaultAssetMetadata(hostUUID)
	var updatedBy string
	var updatedAt time.Time
	err := p.pool.QueryRow(ctx, `SELECT COALESCE(a.hostname,''), m.owner, m.business_service, m.criticality, m.tags,
  m.lifecycle_status, m.decommission_reason, COALESCE(m.department_id::text,''), m.updated_by, m.updated_at
FROM asset_metadata m LEFT JOIN assets a ON a.host_uuid = m.host_uuid
WHERE m.host_uuid=$1`, hostUUID).Scan(
		&m.Hostname, &m.Owner, &m.BusinessService, &m.Criticality, &m.Tags,
		&m.LifecycleStatus, &m.DecommissionReason, &m.DepartmentID, &updatedBy, &updatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return m, nil
	}
	if err != nil {
		return nil, err
	}
	if m.Tags == nil {
		m.Tags = []string{}
	}
	m.UpdatedBy = updatedBy
	m.UpdatedAt = updatedAt
	return m, nil
}

func (p *Postgres) UpsertAssetMetadata(ctx context.Context, m *AssetMetadata, updatedBy string) error {
	if m.Tags == nil {
		m.Tags = []string{}
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	err = tx.QueryRow(ctx, `INSERT INTO asset_metadata
(host_uuid, owner, business_service, criticality, tags, lifecycle_status, decommission_reason, department_id, updated_by, updated_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,NULLIF($8,'')::uuid,$9,now())
ON CONFLICT (host_uuid) DO UPDATE SET
  owner=EXCLUDED.owner,
  business_service=EXCLUDED.business_service,
  criticality=EXCLUDED.criticality,
  tags=EXCLUDED.tags,
  lifecycle_status=EXCLUDED.lifecycle_status,
  decommission_reason=EXCLUDED.decommission_reason,
  department_id=EXCLUDED.department_id,
  updated_by=EXCLUDED.updated_by,
  updated_at=now()
RETURNING updated_at`,
		m.HostUUID, m.Owner, m.BusinessService, m.Criticality, m.Tags,
		m.LifecycleStatus, m.DecommissionReason, m.DepartmentID, updatedBy).Scan(&m.UpdatedAt)
	if err != nil {
		return err
	}
	m.UpdatedBy = updatedBy
	snapshot, err := json.Marshal(m)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO asset_metadata_history (host_uuid, action, snapshot, changed_by)
VALUES ($1, 'updated', $2, $3)`, m.HostUUID, snapshot, updatedBy); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (p *Postgres) DeleteAssetMetadata(ctx context.Context, hostUUID, deletedBy string) (bool, error) {
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback(ctx)
	m := DefaultAssetMetadata(hostUUID)
	var updatedBy string
	var updatedAt time.Time
	err = tx.QueryRow(ctx, `SELECT COALESCE(a.hostname,''), m.owner, m.business_service, m.criticality, m.tags,
  m.lifecycle_status, m.decommission_reason, COALESCE(m.department_id::text,''), m.updated_by, m.updated_at
FROM asset_metadata m LEFT JOIN assets a ON a.host_uuid = m.host_uuid
WHERE m.host_uuid=$1`, hostUUID).Scan(
		&m.Hostname, &m.Owner, &m.BusinessService, &m.Criticality, &m.Tags,
		&m.LifecycleStatus, &m.DecommissionReason, &m.DepartmentID, &updatedBy, &updatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if m.Tags == nil {
		m.Tags = []string{}
	}
	m.UpdatedBy = updatedBy
	m.UpdatedAt = updatedAt
	tag, err := tx.Exec(ctx, `DELETE FROM asset_metadata WHERE host_uuid=$1`, hostUUID)
	if err != nil {
		return false, err
	}
	if tag.RowsAffected() == 0 {
		return false, nil
	}
	snapshot, err := json.Marshal(m)
	if err != nil {
		return false, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO asset_metadata_history (host_uuid, action, snapshot, changed_by)
VALUES ($1, 'deleted', $2, $3)`, hostUUID, snapshot, deletedBy); err != nil {
		return false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return false, err
	}
	return true, nil
}

// ListAssetMetadataHistory returns the most recent metadata snapshots for a
// host (newest first, up to 200 entries).
func (p *Postgres) ListAssetMetadataHistory(ctx context.Context, hostUUID string) ([]AssetMetadataHistory, error) {
	rows, err := p.pool.Query(ctx, `SELECT history_id, host_uuid, action, snapshot, changed_by, changed_at
FROM asset_metadata_history WHERE host_uuid=$1
ORDER BY changed_at DESC, history_id DESC LIMIT 200`, hostUUID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AssetMetadataHistory{}
	for rows.Next() {
		var h AssetMetadataHistory
		var snapshot []byte
		if err := rows.Scan(&h.HistoryID, &h.HostUUID, &h.Action, &snapshot, &h.ChangedBy, &h.ChangedAt); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(snapshot, &h.Snapshot); err != nil {
			return nil, err
		}
		if h.Snapshot.Tags == nil {
			h.Snapshot.Tags = []string{}
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

func (p *Postgres) ListAssetMetadataForTenant(ctx context.Context, tenantID string) ([]AssetMetadata, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	rows, err := p.pool.Query(ctx, `SELECT m.host_uuid, COALESCE(a.hostname,''), m.owner, m.business_service,
  m.criticality, m.tags, m.lifecycle_status, m.decommission_reason, COALESCE(m.department_id::text,''), m.updated_by, m.updated_at
FROM asset_metadata m JOIN assets a ON a.host_uuid = m.host_uuid
WHERE a.tenant_id=$1 ORDER BY a.hostname, m.host_uuid`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AssetMetadata{}
	for rows.Next() {
		var m AssetMetadata
		if err := rows.Scan(&m.HostUUID, &m.Hostname, &m.Owner, &m.BusinessService, &m.Criticality,
			&m.Tags, &m.LifecycleStatus, &m.DecommissionReason, &m.DepartmentID, &m.UpdatedBy, &m.UpdatedAt); err != nil {
			return nil, err
		}
		if m.Tags == nil {
			m.Tags = []string{}
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// ListRegistryAssetsForTenant returns every asset in the tenant with defaults
// for unset lifecycle metadata, ordered by hostname then host id.
func (p *Postgres) ListRegistryAssetsForTenant(ctx context.Context, tenantID string) ([]AssetRegistryEntry, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	rows, err := p.pool.Query(ctx, `SELECT a.host_uuid, a.hostname,
  COALESCE(a.os_name,''), COALESCE(a.os_version,''), COALESCE(a.arch,''),
  COALESCE(a.observed_ip,''), COALESCE(a.dns_name,''),
  COALESCE(m.owner,''), COALESCE(m.business_service,''), COALESCE(m.criticality,'medium'),
  COALESCE(m.tags,'{}'::text[]), COALESCE(m.lifecycle_status,'active'), COALESCE(m.decommission_reason,''),
  COALESCE(m.department_id::text,'')
FROM assets a LEFT JOIN asset_metadata m ON m.host_uuid = a.host_uuid
WHERE a.tenant_id=$1
ORDER BY a.hostname, a.host_uuid`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AssetRegistryEntry{}
	for rows.Next() {
		var e AssetRegistryEntry
		if err := rows.Scan(&e.HostUUID, &e.Hostname, &e.OSName, &e.OSVersion, &e.Arch,
			&e.ObservedIP, &e.DNSName, &e.Owner, &e.BusinessService, &e.Criticality,
			&e.Tags, &e.LifecycleStatus, &e.DecommissionReason, &e.DepartmentID); err != nil {
			return nil, err
		}
		if e.Tags == nil {
			e.Tags = []string{}
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// AssetDepartmentCounts returns direct asset and open-finding counts grouped
// by asset metadata department (empty department_id is the unassigned bucket).
func (p *Postgres) AssetDepartmentCounts(ctx context.Context, tenantID string) ([]DepartmentAssetCount, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	rows, err := p.pool.Query(ctx, `SELECT COALESCE(m.department_id::text,''),
  COUNT(DISTINCT a.host_uuid),
  COUNT(DISTINCT cf.finding_id) FILTER (WHERE COALESCE(cf.status,'open')='open'),
  COUNT(DISTINCT cf.finding_id) FILTER (WHERE COALESCE(cf.status,'open')='open' AND cf.severity >= 5),
  COUNT(DISTINCT cf.finding_id) FILTER (WHERE COALESCE(cf.status,'open')='open' AND cf.severity = 4)
FROM assets a
LEFT JOIN asset_metadata m ON m.host_uuid = a.host_uuid
LEFT JOIN crypto_findings cf ON cf.host_uuid = a.host_uuid
WHERE a.tenant_id=$1
GROUP BY COALESCE(m.department_id::text,'')
ORDER BY COALESCE(m.department_id::text,'')`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []DepartmentAssetCount{}
	for rows.Next() {
		var c DepartmentAssetCount
		if err := rows.Scan(&c.DepartmentID, &c.Assets, &c.OpenFindings, &c.CriticalFindings, &c.HighFindings); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// CapturePostureSnapshot computes the tenant's current overview counts and
// persists a snapshot for trend reporting.
func (p *Postgres) CapturePostureSnapshot(ctx context.Context, tenantID string) (*PostureSnapshot, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	ov, err := p.Overview(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	breakdown, err := json.Marshal(ov.ReadinessBreakdown)
	if err != nil {
		return nil, err
	}
	histogram, err := json.Marshal(ov.AlgorithmHistogram)
	if err != nil {
		return nil, err
	}
	snap := &PostureSnapshot{
		TenantID:           tenantID,
		Assets:             ov.Assets,
		Components:         ov.Components,
		Findings:           ov.Findings,
		CriticalFindings:   ov.CriticalFindings,
		HighFindings:       ov.HighFindings,
		MediumFindings:     ov.MediumFindings,
		LowFindings:        ov.LowFindings,
		OpenMigrations:     ov.OpenMigrations,
		StalledAgents:      ov.StalledAgents,
		ReadinessScore:     ov.ReadinessScore,
		ReadinessBreakdown: ov.ReadinessBreakdown,
		AlgorithmHistogram: ov.AlgorithmHistogram,
	}
	err = p.pool.QueryRow(ctx, `INSERT INTO posture_snapshots
(tenant_id, assets, components, findings, critical_findings, high_findings, medium_findings, low_findings,
 open_migrations, stalled_agents, readiness_score, readiness_breakdown, algorithm_histogram)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12::jsonb,$13::jsonb)
RETURNING snapshot_id, captured_at`,
		snap.TenantID, snap.Assets, snap.Components, snap.Findings, snap.CriticalFindings, snap.HighFindings,
		snap.MediumFindings, snap.LowFindings, snap.OpenMigrations, snap.StalledAgents, snap.ReadinessScore,
		string(breakdown), string(histogram)).Scan(&snap.SnapshotID, &snap.CapturedAt)
	if err != nil {
		return nil, err
	}
	return snap, nil
}

// ListPostureSnapshots returns tenant snapshots captured at or after since in
// chronological order, capped at limit (default 200, max 1000).
func (p *Postgres) ListPostureSnapshots(ctx context.Context, tenantID string, since time.Time, limit int) ([]PostureSnapshot, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	if limit <= 0 {
		limit = 200
	}
	if limit > 1000 {
		limit = 1000
	}
	args := []any{tenantID}
	query := `SELECT snapshot_id, tenant_id, captured_at, assets, components, findings,
  critical_findings, high_findings, medium_findings, low_findings, open_migrations,
  stalled_agents, readiness_score, readiness_breakdown, algorithm_histogram
FROM posture_snapshots WHERE tenant_id=$1`
	if !since.IsZero() {
		args = append(args, since)
		query += fmt.Sprintf(" AND captured_at >= $%d", len(args))
	}
	args = append(args, limit)
	query += fmt.Sprintf(" ORDER BY captured_at ASC, snapshot_id ASC LIMIT $%d", len(args))
	rows, err := p.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PostureSnapshot{}
	for rows.Next() {
		var s PostureSnapshot
		var breakdown, histogram []byte
		if err := rows.Scan(&s.SnapshotID, &s.TenantID, &s.CapturedAt, &s.Assets, &s.Components,
			&s.Findings, &s.CriticalFindings, &s.HighFindings, &s.MediumFindings, &s.LowFindings,
			&s.OpenMigrations, &s.StalledAgents, &s.ReadinessScore, &breakdown, &histogram); err != nil {
			return nil, err
		}
		s.ReadinessBreakdown = map[string]int{}
		s.AlgorithmHistogram = map[string]int64{}
		if len(breakdown) > 0 {
			if err := json.Unmarshal(breakdown, &s.ReadinessBreakdown); err != nil {
				return nil, err
			}
		}
		if len(histogram) > 0 {
			if err := json.Unmarshal(histogram, &s.AlgorithmHistogram); err != nil {
				return nil, err
			}
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

const scanRunSelectCols = `sr.scan_id, sr.host_uuid, COALESCE(a.hostname,''), sr.agent_version,
  sr.os_name, sr.os_version, sr.observed_ip, sr.scan_started, sr.scan_finished, sr.received_at,
  sr.status, sr.component_count, sr.finding_count, sr.critical_count, sr.high_count,
  sr.max_severity, sr.network_observation_count`

func scanScanRun(row pgx.Row) (*ScanRun, error) {
	var s ScanRun
	err := row.Scan(&s.ScanID, &s.HostUUID, &s.Hostname, &s.AgentVersion, &s.OSName, &s.OSVersion,
		&s.ObservedIP, &s.ScanStarted, &s.ScanFinished, &s.ReceivedAt, &s.Status,
		&s.ComponentCount, &s.FindingCount, &s.CriticalCount, &s.HighCount, &s.MaxSeverity,
		&s.NetworkObservationCount)
	if err != nil {
		return nil, err
	}
	return &s, nil
}

func scanSummaryEqual(a, b ScanComponentSummary) bool {
	return a.Version == b.Version &&
		a.ComponentType == b.ComponentType &&
		a.Language == b.Language &&
		a.Reachable == b.Reachable &&
		string(a.Algorithms) == string(b.Algorithms) &&
		string(a.Dependencies) == string(b.Dependencies)
}

func scanComponentKey(c ScanComponentSummary) string {
	key := c.Name + "\x00" + c.FilePath
	if c.Name == "" {
		key = c.BomRef
	}
	return key
}

func scanFindingKey(f ScanFindingSummary) string {
	if f.FindingID != "" {
		return f.FindingID
	}
	return f.PolicyRuleID + "\x00" + f.AssetRef + "\x00" + f.Algorithm
}

// ScanDiff compares two scans for a host (both ids empty = latest two scans,
// newest as to_scan) and reports component and finding changes.
func (p *Postgres) ScanDiff(ctx context.Context, tenantID, hostUUID, fromScanID, toScanID string) (*ScanDiff, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	if hostUUID == "" {
		return nil, pgx.ErrNoRows
	}
	var hostname string
	err := p.pool.QueryRow(ctx, `SELECT hostname FROM assets WHERE host_uuid=$1 AND tenant_id=$2`,
		hostUUID, tenantID).Scan(&hostname)
	if err != nil {
		return nil, err
	}
	loadScan := func(scanID string) (*ScanRun, error) {
		row := p.pool.QueryRow(ctx, `SELECT `+scanRunSelectCols+`
FROM scan_runs sr JOIN assets a ON a.host_uuid = sr.host_uuid
WHERE sr.scan_id=$1 AND sr.host_uuid=$2 AND a.tenant_id=$3`, scanID, hostUUID, tenantID)
		s, err := scanScanRun(row)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrScanNotFound
		}
		return s, err
	}
	var fromScan, toScan *ScanRun
	if fromScanID == "" && toScanID == "" {
		rows, err := p.pool.Query(ctx, `SELECT `+scanRunSelectCols+`
FROM scan_runs sr JOIN assets a ON a.host_uuid = sr.host_uuid
WHERE sr.host_uuid=$1 AND a.tenant_id=$2
ORDER BY sr.scan_finished DESC, sr.scan_id DESC LIMIT 2`, hostUUID, tenantID)
		if err != nil {
			return nil, err
		}
		runs := []*ScanRun{}
		for rows.Next() {
			s, err := scanScanRun(rows)
			if err != nil {
				rows.Close()
				return nil, err
			}
			runs = append(runs, s)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, err
		}
		rows.Close()
		if len(runs) < 2 {
			return nil, ErrNotEnoughScans
		}
		toScan, fromScan = runs[0], runs[1]
	} else {
		if fromScanID == "" || toScanID == "" {
			return nil, ErrNotEnoughScans
		}
		fromScan, err = loadScan(fromScanID)
		if err != nil {
			return nil, err
		}
		toScan, err = loadScan(toScanID)
		if err != nil {
			return nil, err
		}
	}
	loadComponents := func(scanID string) (map[string]ScanComponentSummary, error) {
		rows, err := p.pool.Query(ctx, `SELECT bom_ref, name, version, component_type, file_path,
  language, algorithms, dependencies, reachable
FROM scan_components WHERE scan_id=$1 AND host_uuid=$2`, scanID, hostUUID)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		out := map[string]ScanComponentSummary{}
		for rows.Next() {
			var c ScanComponentSummary
			var algorithms, dependencies []byte
			if err := rows.Scan(&c.BomRef, &c.Name, &c.Version, &c.ComponentType, &c.FilePath,
				&c.Language, &algorithms, &dependencies, &c.Reachable); err != nil {
				return nil, err
			}
			if len(algorithms) > 0 {
				c.Algorithms = append(json.RawMessage(nil), algorithms...)
			}
			if len(dependencies) > 0 {
				c.Dependencies = append(json.RawMessage(nil), dependencies...)
			}
			out[scanComponentKey(c)] = c
		}
		return out, rows.Err()
	}
	loadFindings := func(scanID string) (map[string]ScanFindingSummary, error) {
		rows, err := p.pool.Query(ctx, `SELECT finding_id, severity, title, description, asset_ref,
  algorithm, policy_rule_id, migration_profile, confidence
FROM finding_occurrences WHERE scan_id=$1 AND host_uuid=$2`, scanID, hostUUID)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		out := map[string]ScanFindingSummary{}
		for rows.Next() {
			var f ScanFindingSummary
			if err := rows.Scan(&f.FindingID, &f.Severity, &f.Title, &f.Description, &f.AssetRef,
				&f.Algorithm, &f.PolicyRuleID, &f.MigrationProfile, &f.Confidence); err != nil {
				return nil, err
			}
			out[scanFindingKey(f)] = f
		}
		return out, rows.Err()
	}
	fromComps, err := loadComponents(fromScan.ScanID)
	if err != nil {
		return nil, err
	}
	toComps, err := loadComponents(toScan.ScanID)
	if err != nil {
		return nil, err
	}
	diff := &ScanDiff{
		HostUUID: hostUUID,
		Hostname: hostname,
		FromScan: *fromScan,
		ToScan:   *toScan,
		Components: ScanComponentDiff{
			New: []ScanComponentSummary{}, Removed: []ScanComponentSummary{},
			Changed: []ScanComponentChange{},
		},
		Findings: ScanFindingDiff{
			New: []ScanFindingSummary{}, Resolved: []ScanFindingSummary{},
			Regressed: []ScanFindingChange{},
		},
	}
	for key, toC := range toComps {
		fromC, ok := fromComps[key]
		if !ok {
			diff.Components.New = append(diff.Components.New, toC)
			continue
		}
		if scanSummaryEqual(fromC, toC) {
			diff.Components.Unchanged++
			continue
		}
		fromCopy, toCopy := fromC, toC
		diff.Components.Changed = append(diff.Components.Changed, ScanComponentChange{
			Key: key, Name: toC.Name, FilePath: toC.FilePath, From: &fromCopy, To: &toCopy,
		})
	}
	for key, fromC := range fromComps {
		if _, ok := toComps[key]; !ok {
			diff.Components.Removed = append(diff.Components.Removed, fromC)
		}
	}
	sort.Slice(diff.Components.New, func(i, j int) bool {
		return scanComponentKey(diff.Components.New[i]) < scanComponentKey(diff.Components.New[j])
	})
	sort.Slice(diff.Components.Removed, func(i, j int) bool {
		return scanComponentKey(diff.Components.Removed[i]) < scanComponentKey(diff.Components.Removed[j])
	})
	sort.Slice(diff.Components.Changed, func(i, j int) bool {
		return diff.Components.Changed[i].Key < diff.Components.Changed[j].Key
	})
	fromFindings, err := loadFindings(fromScan.ScanID)
	if err != nil {
		return nil, err
	}
	toFindings, err := loadFindings(toScan.ScanID)
	if err != nil {
		return nil, err
	}
	for key, toF := range toFindings {
		fromF, ok := fromFindings[key]
		if !ok {
			diff.Findings.New = append(diff.Findings.New, toF)
			continue
		}
		if toF.Severity > fromF.Severity {
			fromCopy, toCopy := fromF, toF
			diff.Findings.Regressed = append(diff.Findings.Regressed, ScanFindingChange{
				Key: key, From: &fromCopy, To: &toCopy,
			})
		} else {
			diff.Findings.Persisting++
		}
	}
	for key, fromF := range fromFindings {
		if _, ok := toFindings[key]; !ok {
			diff.Findings.Resolved = append(diff.Findings.Resolved, fromF)
		}
	}
	sort.Slice(diff.Findings.New, func(i, j int) bool {
		return scanFindingKey(diff.Findings.New[i]) < scanFindingKey(diff.Findings.New[j])
	})
	sort.Slice(diff.Findings.Resolved, func(i, j int) bool {
		return scanFindingKey(diff.Findings.Resolved[i]) < scanFindingKey(diff.Findings.Resolved[j])
	})
	sort.Slice(diff.Findings.Regressed, func(i, j int) bool {
		return diff.Findings.Regressed[i].Key < diff.Findings.Regressed[j].Key
	})
	return diff, nil
}

// CreateExportJob records a pending asynchronous export request.
func (p *Postgres) CreateExportJob(ctx context.Context, tenantID, format, requestedBy string) (*ExportJob, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	job := &ExportJob{
		JobID: uuid.NewString(), TenantID: tenantID, Format: format,
		RequestedBy: requestedBy, Status: "pending",
	}
	err := p.pool.QueryRow(ctx, `INSERT INTO export_jobs (job_id, tenant_id, format, requested_by, status)
VALUES ($1,$2,$3,$4,'pending') RETURNING created_at`,
		job.JobID, job.TenantID, job.Format, job.RequestedBy).Scan(&job.CreatedAt)
	if err != nil {
		return nil, err
	}
	return job, nil
}

// GetExportJob returns a tenant-scoped export job including generated body.
func (p *Postgres) GetExportJob(ctx context.Context, tenantID, jobID string) (*ExportJob, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	var j ExportJob
	var body []byte
	err := p.pool.QueryRow(ctx, `SELECT job_id, tenant_id, format, requested_by, status, filename,
  content_type, COALESCE(octet_length(body),0), error, created_at, started_at, completed_at, expires_at, body
FROM export_jobs WHERE tenant_id=$1 AND job_id=$2`, tenantID, jobID).Scan(
		&j.JobID, &j.TenantID, &j.Format, &j.RequestedBy, &j.Status, &j.Filename,
		&j.ContentType, &j.Size, &j.Error, &j.CreatedAt, &j.StartedAt, &j.CompletedAt,
		&j.ExpiresAt, &body)
	if err != nil {
		return nil, err
	}
	j.Body = body
	return &j, nil
}

// ListExportJobs returns recent tenant export job metadata (no bodies).
func (p *Postgres) ListExportJobs(ctx context.Context, tenantID string, limit int) ([]ExportJob, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	rows, err := p.pool.Query(ctx, `SELECT job_id, tenant_id, format, requested_by, status, filename,
  content_type, COALESCE(octet_length(body),0), error, created_at, started_at, completed_at, expires_at
FROM export_jobs WHERE tenant_id=$1 ORDER BY created_at DESC, job_id DESC LIMIT $2`, tenantID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ExportJob{}
	for rows.Next() {
		var j ExportJob
		if err := rows.Scan(&j.JobID, &j.TenantID, &j.Format, &j.RequestedBy, &j.Status,
			&j.Filename, &j.ContentType, &j.Size, &j.Error, &j.CreatedAt, &j.StartedAt,
			&j.CompletedAt, &j.ExpiresAt); err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

// ClaimNextExportJob atomically claims the oldest pending job (safe across
// replicas via FOR UPDATE SKIP LOCKED); returns nil when the queue is empty.
func (p *Postgres) ClaimNextExportJob(ctx context.Context) (*ExportJob, error) {
	var j ExportJob
	err := p.pool.QueryRow(ctx, `WITH next AS (
  SELECT job_id FROM export_jobs
  WHERE status='pending'
  ORDER BY created_at ASC, job_id ASC
  LIMIT 1
  FOR UPDATE SKIP LOCKED
)
UPDATE export_jobs e
SET status='running', started_at=now()
FROM next WHERE e.job_id=next.job_id
RETURNING e.job_id, e.tenant_id, e.format, e.requested_by, e.status, e.created_at, e.started_at`).Scan(
		&j.JobID, &j.TenantID, &j.Format, &j.RequestedBy, &j.Status, &j.CreatedAt, &j.StartedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &j, nil
}

// CompleteExportJob stores the generated artifact and marks a job completed.
func (p *Postgres) CompleteExportJob(ctx context.Context, jobID string, body []byte, filename, contentType string) error {
	_, err := p.pool.Exec(ctx, `UPDATE export_jobs
SET status='completed', body=$2, filename=$3, content_type=$4, error='',
    completed_at=now(), expires_at=now() + interval '7 days'
WHERE job_id=$1 AND status='running'`, jobID, body, filename, contentType)
	return err
}

// FailExportJob marks a running job failed with an error message.
func (p *Postgres) FailExportJob(ctx context.Context, jobID, errMsg string) error {
	_, err := p.pool.Exec(ctx, `UPDATE export_jobs
SET status='failed', error=$2, completed_at=now(), expires_at=now() + interval '7 days'
WHERE job_id=$1 AND status='running'`, jobID, errMsg)
	return err
}

// PruneExpiredExportJobs removes completed/failed jobs past their expiry.
func (p *Postgres) PruneExpiredExportJobs(ctx context.Context) error {
	_, err := p.pool.Exec(ctx, `DELETE FROM export_jobs
WHERE status IN ('completed','failed') AND expires_at IS NOT NULL AND expires_at < now()`)
	return err
}

// llmBatchStatusString derives the externally visible batch state from its
// item counts and cancellation flag.
func llmBatchStatusString(b *LLMBatch) string {
	if b == nil {
		return ""
	}
	if b.CancelRequested {
		if b.Running > 0 {
			return "cancelling"
		}
		return "cancelled"
	}
	if b.Running > 0 {
		return "running"
	}
	if b.Queued > 0 {
		return "queued"
	}
	if b.Failed > 0 && b.Completed > 0 {
		return "partial"
	}
	if b.Failed > 0 {
		return "failed"
	}
	return "completed"
}

// CreateLLMBatch inserts a durable batch and its queued finding items atomically.
func (p *Postgres) CreateLLMBatch(ctx context.Context, batch *LLMBatch, items []LLMBatchItem) error {
	if batch == nil {
		return errors.New("nil LLM batch")
	}
	if batch.TenantID == "" {
		batch.TenantID = "default"
	}
	if batch.BatchID == "" {
		batch.BatchID = uuid.NewString()
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	err = tx.QueryRow(ctx, `INSERT INTO llm_batches
(batch_id, tenant_id, created_by, job_type, skipped, expires_at)
VALUES ($1,$2,$3,$4,$5,$6) RETURNING created_at, updated_at`,
		batch.BatchID, batch.TenantID, batch.CreatedBy, batch.JobType, batch.Skipped, batch.ExpiresAt).
		Scan(&batch.CreatedAt, &batch.UpdatedAt)
	if err != nil {
		return err
	}
	for _, it := range items {
		status := it.Status
		if status == "" {
			status = "queued"
		}
		if _, err := tx.Exec(ctx, `INSERT INTO llm_batch_items
(batch_id, finding_id, job_id, status, error) VALUES ($1,$2,$3,$4,$5)`,
			batch.BatchID, it.FindingID, it.JobID, status, it.Error); err != nil {
			return err
		}
	}
	batch.Total = len(items)
	batch.Queued = 0
	for _, it := range items {
		if it.Status == "" || it.Status == "queued" {
			batch.Queued++
		}
	}
	return tx.Commit(ctx)
}

// GetLLMBatch returns one tenant-scoped batch with counts, jobs and errors.
func (p *Postgres) GetLLMBatch(ctx context.Context, tenantID, batchID string) (*LLMBatch, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	var b LLMBatch
	err := p.pool.QueryRow(ctx, `SELECT batch_id, tenant_id, created_by, job_type, skipped,
  cancel_requested, created_at, updated_at, cancelled_at, expires_at
FROM llm_batches WHERE batch_id=$1 AND tenant_id=$2`, batchID, tenantID).Scan(
		&b.BatchID, &b.TenantID, &b.CreatedBy, &b.JobType, &b.Skipped,
		&b.CancelRequested, &b.CreatedAt, &b.UpdatedAt, &b.CancelledAt, &b.ExpiresAt)
	if err != nil {
		return nil, err
	}
	rows, err := p.pool.Query(ctx, `SELECT finding_id, job_id, status, error
FROM llm_batch_items WHERE batch_id=$1 ORDER BY created_at, finding_id`, batchID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	b.Jobs = map[string]string{}
	errorsByFinding := map[string]string{}
	for rows.Next() {
		var findingID, jobID, status, errMsg string
		if err := rows.Scan(&findingID, &jobID, &status, &errMsg); err != nil {
			return nil, err
		}
		b.Total++
		switch status {
		case "queued":
			b.Queued++
		case "running":
			b.Running++
		case "completed":
			b.Completed++
		case "failed":
			b.Failed++
		case "cancelled":
			b.Cancelled++
		}
		if jobID != "" {
			b.Jobs[findingID] = jobID
		}
		if errMsg != "" {
			errorsByFinding[findingID] = errMsg
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(errorsByFinding) > 0 {
		b.Errors = errorsByFinding
	}
	b.Status = llmBatchStatusString(&b)
	return &b, nil
}

// ListLLMBatches lists recent tenant batches with computed item counts.
func (p *Postgres) ListLLMBatches(ctx context.Context, tenantID string, limit int) ([]LLMBatch, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	rows, err := p.pool.Query(ctx, `SELECT b.batch_id, b.tenant_id, b.created_by, b.job_type,
  b.skipped, b.cancel_requested, b.created_at, b.updated_at, b.cancelled_at, b.expires_at,
  COUNT(i.finding_id)::int,
  COUNT(*) FILTER (WHERE i.status='queued')::int,
  COUNT(*) FILTER (WHERE i.status='running')::int,
  COUNT(*) FILTER (WHERE i.status='completed')::int,
  COUNT(*) FILTER (WHERE i.status='failed')::int,
  COUNT(*) FILTER (WHERE i.status='cancelled')::int
FROM llm_batches b
LEFT JOIN llm_batch_items i ON i.batch_id=b.batch_id
WHERE b.tenant_id=$1
GROUP BY b.batch_id
ORDER BY b.created_at DESC, b.batch_id DESC
LIMIT $2`, tenantID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []LLMBatch{}
	for rows.Next() {
		var b LLMBatch
		if err := rows.Scan(&b.BatchID, &b.TenantID, &b.CreatedBy, &b.JobType,
			&b.Skipped, &b.CancelRequested, &b.CreatedAt, &b.UpdatedAt, &b.CancelledAt, &b.ExpiresAt,
			&b.Total, &b.Queued, &b.Running, &b.Completed, &b.Failed, &b.Cancelled); err != nil {
			return nil, err
		}
		b.Status = llmBatchStatusString(&b)
		out = append(out, b)
	}
	return out, rows.Err()
}

// CancelLLMBatch flags a tenant batch cancelled and cancels its queued/running
// items so no further LLM calls are claimed.
func (p *Postgres) CancelLLMBatch(ctx context.Context, tenantID, batchID string) (*LLMBatch, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	tag, err := tx.Exec(ctx, `UPDATE llm_batches
SET cancel_requested=true, cancelled_at=COALESCE(cancelled_at, now()), updated_at=now()
WHERE batch_id=$1 AND tenant_id=$2`, batchID, tenantID)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, pgx.ErrNoRows
	}
	if _, err := tx.Exec(ctx, `UPDATE llm_batch_items
SET status='cancelled', error='cancelled', updated_at=now(), completed_at=now()
WHERE batch_id=$1 AND status IN ('queued','running')`, batchID); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return p.GetLLMBatch(ctx, tenantID, batchID)
}

// RetryFailedLLMBatchItems resets failed items to queued for another worker pass.
func (p *Postgres) RetryFailedLLMBatchItems(ctx context.Context, tenantID, batchID string) (*LLMBatch, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var exists bool
	if err := tx.QueryRow(ctx, `UPDATE llm_batches SET updated_at=now()
WHERE batch_id=$1 AND tenant_id=$2 RETURNING true`, batchID, tenantID).Scan(&exists); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `UPDATE llm_batch_items
SET status='queued', error='', updated_at=now(), started_at=NULL, completed_at=NULL
WHERE batch_id=$1 AND status='failed'`, batchID); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return p.GetLLMBatch(ctx, tenantID, batchID)
}

// ClaimNextLLMBatchItem claims one queued item across replicas using
// FOR UPDATE SKIP LOCKED. Running items whose worker lease is older than ten
// minutes are reclaimed so a crashed replica does not strand the batch.
func (p *Postgres) ClaimNextLLMBatchItem(ctx context.Context) (*LLMBatchItem, error) {
	var it LLMBatchItem
	err := p.pool.QueryRow(ctx, `WITH next AS (
  SELECT i.batch_id, i.finding_id
  FROM llm_batch_items i
  JOIN llm_batches b ON b.batch_id=i.batch_id
  WHERE (i.status='queued' OR
         (i.status='running' AND i.started_at IS NOT NULL AND i.started_at < now() - interval '10 minutes'))
    AND NOT b.cancel_requested
    AND (b.expires_at IS NULL OR b.expires_at > now())
  ORDER BY i.created_at ASC, i.batch_id ASC, i.finding_id ASC
  LIMIT 1
  FOR UPDATE OF i SKIP LOCKED
)
UPDATE llm_batch_items i
SET status='running', attempts=i.attempts+1, error='',
    started_at=now(), completed_at=NULL, updated_at=now()
FROM next, llm_batches b
WHERE i.batch_id=next.batch_id AND i.finding_id=next.finding_id AND b.batch_id=i.batch_id
RETURNING i.batch_id, b.tenant_id, i.finding_id, i.job_id, b.job_type,
          i.status, i.attempts, i.error`).Scan(
		&it.BatchID, &it.TenantID, &it.FindingID, &it.JobID, &it.JobType,
		&it.Status, &it.Attempts, &it.Error)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &it, nil
}

// CompleteLLMBatchItem records the outcome of a claimed item. Status "queued"
// releases the item for retry (e.g. graceful shutdown) without marking it done.
func (p *Postgres) CompleteLLMBatchItem(ctx context.Context, batchID, findingID, status, errMsg string) error {
	_, err := p.pool.Exec(ctx, `WITH done AS (
  UPDATE llm_batch_items
  SET status=$3, error=$4, updated_at=now(),
      started_at=CASE WHEN $3='queued' THEN NULL ELSE started_at END,
      completed_at=CASE WHEN $3 IN ('completed','failed','cancelled') THEN now() ELSE NULL END
  WHERE batch_id=$1 AND finding_id=$2 AND status='running'
  RETURNING batch_id
)
UPDATE llm_batches SET updated_at=now() WHERE batch_id IN (SELECT batch_id FROM done)`,
		batchID, findingID, status, errMsg)
	return err
}

// PruneExpiredLLMBatches deletes batches past their TTL; items cascade.
func (p *Postgres) PruneExpiredLLMBatches(ctx context.Context) error {
	_, err := p.pool.Exec(ctx, `DELETE FROM llm_batches
WHERE expires_at IS NOT NULL AND expires_at < now()`)
	return err
}

// AgentUpdatePolicy is the per-tenant agent auto-update rollout policy:
// agents only receive update artifacts when their update channel matches,
// rollouts are not paused, and (for staged rollouts) their deterministic
// host_uuid bucket falls inside rollout_percent (0..100).
// AgentUpdateRing is one ordered staged rollout ring. A host is evaluated
// against the first ring whose target_group_ids include one of its groups, or
// the catch-all ring with empty target_group_ids (only valid as the final ring).
type AgentUpdateRing struct {
	Name           string   `json:"name"`
	TargetGroupIDs []string `json:"target_group_ids"`
	RolloutPercent int      `json:"rollout_percent"`
}

type AgentUpdatePolicy struct {
	TenantID                          string            `json:"tenant_id"`
	Channel                           string            `json:"channel"`
	RolloutPercent                    int               `json:"rollout_percent"`
	Paused                            bool              `json:"paused"`
	MaintenanceStart                  string            `json:"maintenance_start,omitempty"`
	MaintenanceEnd                    string            `json:"maintenance_end,omitempty"`
	TargetGroupIDs                    []string          `json:"target_group_ids"`
	RolloutRings                      []AgentUpdateRing `json:"rollout_rings"`
	PromotionMinCoveragePercent       int               `json:"promotion_min_coverage_percent"`
	PromotionMaxCommandFailurePercent int               `json:"promotion_max_command_failure_percent"`
	UpdatedBy                         string            `json:"updated_by,omitempty"`
	UpdatedAt                         time.Time         `json:"updated_at,omitempty"`
}

// DefaultAgentUpdatePolicy returns the default policy (stable channel, 100%).
func DefaultAgentUpdatePolicy(tenantID string) *AgentUpdatePolicy {
	if tenantID == "" {
		tenantID = "default"
	}
	return &AgentUpdatePolicy{
		TenantID: tenantID, Channel: "stable", RolloutPercent: 100,
		TargetGroupIDs: []string{}, RolloutRings: []AgentUpdateRing{},
		PromotionMinCoveragePercent: 0, PromotionMaxCommandFailurePercent: 100,
	}
}

// GetAgentUpdatePolicy returns a tenant's update rollout policy with defaults
// when no row exists.
func (p *Postgres) GetAgentUpdatePolicy(ctx context.Context, tenantID string) (*AgentUpdatePolicy, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	pol := DefaultAgentUpdatePolicy(tenantID)
	var updatedBy string
	var updatedAt time.Time
	var ringsRaw []byte
	err := p.pool.QueryRow(ctx, `SELECT channel, rollout_percent, paused, maintenance_start, maintenance_end, target_group_ids, rollout_rings, promotion_min_coverage_percent, promotion_max_command_failure_percent, updated_by, updated_at
FROM agent_update_policies WHERE tenant_id=$1`, tenantID).Scan(&pol.Channel, &pol.RolloutPercent, &pol.Paused,
		&pol.MaintenanceStart, &pol.MaintenanceEnd, &pol.TargetGroupIDs, &ringsRaw,
		&pol.PromotionMinCoveragePercent, &pol.PromotionMaxCommandFailurePercent, &updatedBy, &updatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return pol, nil
	}
	if err != nil {
		return nil, err
	}
	if pol.TargetGroupIDs == nil {
		pol.TargetGroupIDs = []string{}
	}
	if len(ringsRaw) > 0 {
		if err := json.Unmarshal(ringsRaw, &pol.RolloutRings); err != nil {
			return nil, err
		}
	}
	if pol.RolloutRings == nil {
		pol.RolloutRings = []AgentUpdateRing{}
	}
	pol.UpdatedBy = updatedBy
	pol.UpdatedAt = updatedAt
	return pol, nil
}

// UpsertAgentUpdatePolicy creates or updates a tenant's rollout policy.
func (p *Postgres) UpsertAgentUpdatePolicy(ctx context.Context, tenantID string, pol *AgentUpdatePolicy, updatedBy string) error {
	if tenantID == "" {
		tenantID = "default"
	}
	if pol.Channel == "" {
		pol.Channel = "stable"
	}
	if pol.TargetGroupIDs == nil {
		pol.TargetGroupIDs = []string{}
	}
	if pol.RolloutRings == nil {
		pol.RolloutRings = []AgentUpdateRing{}
	}
	ringsRaw, err := json.Marshal(pol.RolloutRings)
	if err != nil {
		return err
	}
	err = p.pool.QueryRow(ctx, `INSERT INTO agent_update_policies
(tenant_id, channel, rollout_percent, paused, maintenance_start, maintenance_end, target_group_ids, rollout_rings, promotion_min_coverage_percent, promotion_max_command_failure_percent, updated_by, updated_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9,$10,$11,now())
ON CONFLICT (tenant_id) DO UPDATE SET
  channel=EXCLUDED.channel,
  rollout_percent=EXCLUDED.rollout_percent,
  paused=EXCLUDED.paused,
  maintenance_start=EXCLUDED.maintenance_start,
  maintenance_end=EXCLUDED.maintenance_end,
  target_group_ids=EXCLUDED.target_group_ids,
  rollout_rings=EXCLUDED.rollout_rings,
  promotion_min_coverage_percent=EXCLUDED.promotion_min_coverage_percent,
  promotion_max_command_failure_percent=EXCLUDED.promotion_max_command_failure_percent,
  updated_by=EXCLUDED.updated_by,
  updated_at=now()
RETURNING updated_at`, tenantID, pol.Channel, pol.RolloutPercent, pol.Paused,
		pol.MaintenanceStart, pol.MaintenanceEnd, pol.TargetGroupIDs, string(ringsRaw),
		pol.PromotionMinCoveragePercent, pol.PromotionMaxCommandFailurePercent, updatedBy).Scan(&pol.UpdatedAt)
	if err != nil {
		return err
	}
	pol.TenantID = tenantID
	pol.UpdatedBy = updatedBy
	return nil
}

// TenantDataExport is a tenant-scoped DSAR/export bundle. Secret material
// (password hashes, MFA secrets, API/enrollment token hashes, OIDC client
// secrets, agent key material, LLM API keys) is stripped from every section.
type TenantDataExport struct {
	ExportVersion             int             `json:"export_version"`
	ExportedAt                time.Time       `json:"exported_at"`
	TenantID                  string          `json:"tenant_id"`
	Tenant                    *Tenant         `json:"tenant,omitempty"`
	TenantSettings            json.RawMessage `json:"tenant_settings"`
	TenantFeatureFlags        json.RawMessage `json:"tenant_feature_flags"`
	TenantPolicyGitConfigs    json.RawMessage `json:"tenant_policy_git_configs"`
	TenantLDAPConfigs         json.RawMessage `json:"tenant_ldap_configs"`
	LDAPUserProfiles          json.RawMessage `json:"ldap_user_profiles"`
	TenantCMDBConfigs         json.RawMessage `json:"tenant_cmdb_configs"`
	TenantPKIConfigs          json.RawMessage `json:"tenant_pki_configs"`
	TenantPKICertificates     json.RawMessage `json:"tenant_pki_certificates"`
	TenantKMSConfigs          json.RawMessage `json:"tenant_kms_configs"`
	TenantKMSKeys             json.RawMessage `json:"tenant_kms_keys"`
	TenantPolicyProfiles      json.RawMessage `json:"tenant_policy_profiles"`
	TenantPolicyRevisions     json.RawMessage `json:"tenant_policy_revisions"`
	TenantPolicyProposals     json.RawMessage `json:"tenant_policy_proposals"`
	MitigationWindows         json.RawMessage `json:"mitigation_windows"`
	RiskRegister              json.RawMessage `json:"risk_register"`
	CustomDashboards          json.RawMessage `json:"custom_dashboards"`
	SocCases                  json.RawMessage `json:"soc_cases"`
	CaseSLAPolicies           json.RawMessage `json:"case_sla_policies"`
	CaseApprovalPolicies      json.RawMessage `json:"case_approval_policies"`
	CaseApprovals             json.RawMessage `json:"case_approvals"`
	Departments               json.RawMessage `json:"departments"`
	TenantMemberships         json.RawMessage `json:"tenant_memberships"`
	PermissionGroups          json.RawMessage `json:"permission_groups"`
	BreakGlassAccounts        json.RawMessage `json:"break_glass_accounts"`
	CaseEvidence              json.RawMessage `json:"case_evidence"`
	CaseComments              json.RawMessage `json:"case_comments"`
	CaseWatchers              json.RawMessage `json:"case_watchers"`
	CaseAssignmentRules       json.RawMessage `json:"case_assignment_rules"`
	MigrationApprovalPolicies json.RawMessage `json:"migration_approval_policies"`
	MigrationApprovals        json.RawMessage `json:"migration_approvals"`
	CaseTicketLinks           json.RawMessage `json:"case_ticket_links"`
	TenantPolicyState         json.RawMessage `json:"tenant_policy_state"`
	TenantLLMConfigs          json.RawMessage `json:"tenant_llm_configs"`
	TenantDataKeys            json.RawMessage `json:"tenant_data_keys"`
	ReadinessConfigs          json.RawMessage `json:"tenant_readiness_configs"`
	AgentUpdatePolicies       json.RawMessage `json:"agent_update_policies"`
	OIDCConfigs               json.RawMessage `json:"tenant_oidc_configs"`
	OIDCIdentities            json.RawMessage `json:"oidc_identities"`
	TenantSAMLConfigs         json.RawMessage `json:"tenant_saml_configs"`
	SAMLIdentities            json.RawMessage `json:"saml_identities"`
	LocalUsers                json.RawMessage `json:"local_users"`
	SCIMProfiles              json.RawMessage `json:"scim_user_profiles"`
	APITokens                 json.RawMessage `json:"api_tokens"`
	EnrollmentTokens          json.RawMessage `json:"agent_enrollment_tokens"`
	AgentCredentials          json.RawMessage `json:"agent_credentials"`
	Assets                    json.RawMessage `json:"assets"`
	AssetMetadata             json.RawMessage `json:"asset_metadata"`
	AssetMetadataHistory      json.RawMessage `json:"asset_metadata_history"`
	ExportJobs                json.RawMessage `json:"export_jobs"`
	WebhookDeliveries         json.RawMessage `json:"webhook_deliveries"`
	LLMBatches                json.RawMessage `json:"llm_batches"`
	LLMBatchItems             json.RawMessage `json:"llm_batch_items"`
	ScanRuns                  json.RawMessage `json:"scan_runs"`
	TelemetrySummary          json.RawMessage `json:"telemetry_summary"`
	Findings                  json.RawMessage `json:"crypto_findings"`
	FindingComments           json.RawMessage `json:"finding_comments"`
	FindingAssignments        json.RawMessage `json:"finding_assignments"`
	FindingLifecycleEvents    json.RawMessage `json:"finding_lifecycle_events"`
	FindingOutcomes           json.RawMessage `json:"finding_outcomes"`
	FindingSavedViews         json.RawMessage `json:"finding_saved_views"`
	FindingBaselines          json.RawMessage `json:"finding_baselines"`
	AuditLogs                 json.RawMessage `json:"audit_logs"`
	FleetConfigs              json.RawMessage `json:"fleet_configs"`
	ConfigProfiles            json.RawMessage `json:"config_profiles"`
	AgentGroups               json.RawMessage `json:"agent_groups"`
	AgentBulkOperations       json.RawMessage `json:"agent_bulk_operations"`
	AgentBulkOperationItems   json.RawMessage `json:"agent_bulk_operation_items"`
	AgentQuarantines          json.RawMessage `json:"agent_quarantines"`
	PluginRegistry            json.RawMessage `json:"plugin_registry"`
	AgentlessCredentials      json.RawMessage `json:"agentless_credentials"`
	AgentlessTargets          json.RawMessage `json:"agentless_targets"`
	AgentlessSchedules        json.RawMessage `json:"agentless_schedules"`
	AgentlessScanJobs         json.RawMessage `json:"agentless_scan_jobs"`
	OAuthClients              json.RawMessage `json:"oauth_clients"`
	RetentionPolicies         json.RawMessage `json:"fleet_retention_policies"`
	ComplianceExceptions      json.RawMessage `json:"compliance_exceptions"`
	WavePlans                 json.RawMessage `json:"wave_plans"`
	Webhooks                  json.RawMessage `json:"fleet_webhooks"`
	NotificationRoutes        json.RawMessage `json:"notification_routes"`
	NotificationDeliveries    json.RawMessage `json:"notification_deliveries"`
	ReportSchedules           json.RawMessage `json:"report_schedules"`
	CrisisPlans               json.RawMessage `json:"crisis_plans"`
	CrisisActions             json.RawMessage `json:"crisis_actions"`
	CrisisDrills              json.RawMessage `json:"crisis_drills"`
	CrisisTriggerRules        json.RawMessage `json:"crisis_trigger_rules"`
	CrisisNarratives          json.RawMessage `json:"crisis_narratives"`
	CrisisNarrativeRevisions  json.RawMessage `json:"crisis_narrative_revisions"`
	Notes                     string          `json:"notes,omitempty"`
}

// exportJSON aggregates a SELECT (aliased as t) into a JSON array, optionally
// stripping sensitive columns from each row with PostgreSQL jsonb `-`.
func (p *Postgres) exportJSON(ctx context.Context, selectSQL string, strip []string, args ...any) (json.RawMessage, error) {
	expr := "to_jsonb(t)"
	for _, col := range strip {
		expr += fmt.Sprintf(" - '%s'", strings.ReplaceAll(col, "'", ""))
	}
	var raw []byte
	q := "SELECT COALESCE(json_agg(" + expr + "), '[]'::json) FROM (" + selectSQL + ") t"
	if err := p.pool.QueryRow(ctx, q, args...).Scan(&raw); err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		raw = []byte("[]")
	}
	return json.RawMessage(raw), nil
}

// ExportTenantData collects a tenant's data for DSAR/portability export.
// Raw telemetry payload JSON blobs are summarized (metadata only).
func (p *Postgres) ExportTenantData(ctx context.Context, tenantID string) (*TenantDataExport, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	var t Tenant
	if err := p.pool.QueryRow(ctx, `SELECT tenant_id, name, status, created_at FROM tenants WHERE tenant_id=$1`, tenantID).
		Scan(&t.TenantID, &t.Name, &t.Status, &t.CreatedAt); err != nil {
		return nil, err
	}
	out := &TenantDataExport{
		ExportVersion: 1,
		ExportedAt:    time.Now().UTC(),
		TenantID:      tenantID,
		Tenant:        &t,
		Notes:         "Raw telemetry_payloads payload/cyclone_dx blobs are excluded (summary metadata included); secret hashes/keys are stripped.",
	}
	assetTenant := "SELECT host_uuid FROM assets WHERE tenant_id=$1"
	findingTenant := "SELECT cf.finding_id FROM crypto_findings cf JOIN assets a ON a.host_uuid=cf.host_uuid WHERE a.tenant_id=$1"
	sections := []struct {
		dst   *json.RawMessage
		sql   string
		strip []string
	}{
		{&out.TenantSettings, `SELECT * FROM tenant_settings WHERE tenant_id=$1`, nil},
		{&out.TenantFeatureFlags, `SELECT * FROM tenant_feature_flags WHERE tenant_id=$1`, nil},
		{&out.TenantPolicyGitConfigs, `SELECT * FROM tenant_policy_git_configs WHERE tenant_id=$1`, []string{"token_ciphertext"}},
		{&out.TenantLDAPConfigs, `SELECT * FROM tenant_ldap_configs WHERE tenant_id=$1`, []string{"bind_password_ciphertext"}},
		{&out.LDAPUserProfiles, `SELECT * FROM ldap_user_profiles WHERE tenant_id=$1 ORDER BY username`, nil},
		{&out.TenantCMDBConfigs, `SELECT * FROM tenant_cmdb_configs WHERE tenant_id=$1`, []string{"password_ciphertext"}},
		{&out.TenantPKIConfigs, `SELECT * FROM tenant_pki_configs WHERE tenant_id=$1`, []string{"token_ciphertext"}},
		{&out.TenantPKICertificates, `SELECT * FROM tenant_pki_certificates WHERE tenant_id=$1 ORDER BY not_after`, nil},
		{&out.TenantKMSConfigs, `SELECT * FROM tenant_kms_configs WHERE tenant_id=$1`, []string{"secret_ciphertext", "session_token_ciphertext"}},
		{&out.TenantKMSKeys, `SELECT * FROM tenant_kms_keys WHERE tenant_id=$1 ORDER BY key_id`, nil},
		{&out.TenantPolicyProfiles, `SELECT * FROM tenant_policy_profiles WHERE tenant_id=$1 ORDER BY version`, nil},
		{&out.TenantPolicyRevisions, `SELECT * FROM tenant_policy_revisions WHERE tenant_id=$1 ORDER BY revision_id`, nil},
		{&out.TenantPolicyState, `SELECT * FROM tenant_policy_state WHERE tenant_id=$1`, nil},
		{&out.TenantLLMConfigs, `SELECT * FROM tenant_llm_configs WHERE tenant_id=$1`, []string{"api_key_ciphertext"}},
		{&out.TenantDataKeys, `SELECT * FROM tenant_data_keys WHERE tenant_id=$1 ORDER BY created_at DESC, key_id DESC`, []string{"wrapped_key"}},
		{&out.ReadinessConfigs, `SELECT * FROM tenant_readiness_configs WHERE tenant_id=$1`, nil},
		{&out.AgentUpdatePolicies, `SELECT * FROM agent_update_policies WHERE tenant_id=$1`, nil},
		{&out.OIDCConfigs, `SELECT * FROM tenant_oidc_configs WHERE tenant_id=$1`, []string{"client_secret"}},
		{&out.OIDCIdentities, `SELECT * FROM oidc_identities WHERE tenant_id=$1 ORDER BY created_at`, nil},
		{&out.TenantSAMLConfigs, `SELECT * FROM tenant_saml_configs WHERE tenant_id=$1`, nil},
		{&out.SAMLIdentities, `SELECT * FROM saml_identities WHERE tenant_id=$1 ORDER BY created_at`, nil},
		{&out.PermissionGroups, `SELECT * FROM permission_groups WHERE tenant_id=$1 ORDER BY name`, nil},
		{&out.LocalUsers, `SELECT * FROM local_users WHERE tenant_id=$1 ORDER BY username`, []string{"password_hash", "mfa_secret"}},
		{&out.BreakGlassAccounts, `SELECT * FROM break_glass_accounts WHERE tenant_id=$1 ORDER BY created_at DESC`, nil},
		{&out.SCIMProfiles, `SELECT p.* FROM scim_user_profiles p JOIN local_users u ON u.username=p.username WHERE u.tenant_id=$1 ORDER BY p.username`, nil},
		{&out.APITokens, `SELECT * FROM api_tokens WHERE tenant_id=$1 ORDER BY created_at`, []string{"token_hash"}},
		{&out.EnrollmentTokens, `SELECT * FROM agent_enrollment_tokens WHERE tenant_id=$1 ORDER BY created_at`, []string{"token_hash"}},
		{&out.AgentCredentials, `SELECT * FROM agent_credentials WHERE tenant_id=$1 ORDER BY enrolled_at`, []string{"key_enc"}},
		{&out.Assets, `SELECT * FROM assets WHERE tenant_id=$1 ORDER BY host_uuid`, nil},
		{&out.AssetMetadata, `SELECT m.* FROM asset_metadata m JOIN assets a ON a.host_uuid=m.host_uuid WHERE a.tenant_id=$1 ORDER BY m.host_uuid`, nil},
		{&out.AssetMetadataHistory, `SELECT h.* FROM asset_metadata_history h JOIN assets a ON a.host_uuid=h.host_uuid WHERE a.tenant_id=$1 ORDER BY h.history_id`, nil},
		{&out.ExportJobs, `SELECT job_id, tenant_id, format, requested_by, status, filename, content_type,
  COALESCE(octet_length(body),0) AS size, error, created_at, started_at, completed_at, expires_at
FROM export_jobs WHERE tenant_id=$1 ORDER BY created_at DESC`, nil},
		{&out.WebhookDeliveries, `SELECT * FROM webhook_deliveries WHERE tenant_id=$1 ORDER BY created_at DESC`, nil},
		{&out.LLMBatches, `SELECT * FROM llm_batches WHERE tenant_id=$1 ORDER BY created_at DESC`, nil},
		{&out.LLMBatchItems, `SELECT i.* FROM llm_batch_items i JOIN llm_batches b ON b.batch_id=i.batch_id WHERE b.tenant_id=$1 ORDER BY i.created_at, i.finding_id`, nil},
		{&out.ScanRuns, `SELECT * FROM scan_runs WHERE host_uuid IN (` + assetTenant + `) ORDER BY scan_finished DESC`, nil},
		{&out.TelemetrySummary, `SELECT telemetry_id, host_uuid, scan_started, scan_finished, component_count, finding_count, network_observation_count, received_at FROM telemetry_payloads WHERE host_uuid IN (` + assetTenant + `) ORDER BY received_at DESC`, nil},
		{&out.TenantPolicyProposals, `SELECT * FROM tenant_policy_proposals WHERE tenant_id=$1 ORDER BY requested_at DESC`, nil},
		{&out.MitigationWindows, `SELECT * FROM mitigation_windows WHERE tenant_id=$1 ORDER BY starts_at DESC`, nil},
		{&out.RiskRegister, `SELECT * FROM risk_register_entries WHERE tenant_id=$1 ORDER BY score DESC, updated_at DESC`, nil},
		{&out.CustomDashboards, `SELECT * FROM custom_dashboards WHERE tenant_id=$1 ORDER BY created_at`, nil},
		{&out.SocCases, `SELECT * FROM soc_cases WHERE tenant_id=$1 ORDER BY created_at`, nil},
		{&out.CaseSLAPolicies, `SELECT * FROM case_sla_policies WHERE tenant_id=$1 ORDER BY priority`, nil},
		{&out.CaseApprovalPolicies, `SELECT * FROM case_approval_policies WHERE tenant_id=$1`, nil},
		{&out.CaseApprovals, `SELECT * FROM case_approvals WHERE tenant_id=$1 ORDER BY created_at`, nil},
		{&out.CaseEvidence, `SELECT * FROM case_evidence WHERE tenant_id=$1 ORDER BY created_at`, nil},
		{&out.CaseComments, `SELECT * FROM case_comments WHERE tenant_id=$1 ORDER BY created_at`, nil},
		{&out.CaseWatchers, `SELECT * FROM case_watchers WHERE tenant_id=$1 ORDER BY created_at`, nil},
		{&out.CaseAssignmentRules, `SELECT * FROM case_assignment_rules WHERE tenant_id=$1 ORDER BY queue`, nil},
		{&out.MigrationApprovalPolicies, `SELECT * FROM migration_approval_policies WHERE tenant_id=$1`, nil},
		{&out.MigrationApprovals, `SELECT * FROM migration_approvals WHERE tenant_id=$1 ORDER BY created_at`, nil},
		{&out.CaseTicketLinks, `SELECT * FROM case_ticket_links WHERE tenant_id=$1 ORDER BY created_at`, nil},
		{&out.Departments, `SELECT * FROM departments WHERE tenant_id=$1 ORDER BY created_at`, nil},
		{&out.TenantMemberships, `SELECT * FROM tenant_memberships
WHERE tenant_id=$1 OR username IN (SELECT username FROM local_users WHERE tenant_id=$1)
ORDER BY username, tenant_id`, nil},
		{&out.Findings, `SELECT cf.* FROM crypto_findings cf JOIN assets a ON a.host_uuid=cf.host_uuid WHERE a.tenant_id=$1 ORDER BY cf.created_at`, nil},
		{&out.FindingComments, `SELECT * FROM finding_comments WHERE finding_id IN (` + findingTenant + `) ORDER BY created_at`, nil},
		{&out.FindingAssignments, `SELECT * FROM finding_assignments WHERE finding_id IN (` + findingTenant + `)`, nil},
		{&out.FindingLifecycleEvents, `SELECT * FROM finding_lifecycle_events WHERE finding_id IN (` + findingTenant + `) ORDER BY occurred_at`, nil},
		{&out.FindingOutcomes, `SELECT * FROM finding_outcomes WHERE finding_id IN (` + findingTenant + `) ORDER BY recorded_at`, nil},
		{&out.FindingSavedViews, `SELECT * FROM finding_saved_views WHERE tenant_id=$1 ORDER BY name, view_id`, nil},
		{&out.FindingBaselines, `SELECT * FROM finding_baselines WHERE tenant_id=$1 ORDER BY created_at DESC`, nil},
		{&out.AuditLogs, `SELECT * FROM audit_logs WHERE tenant_id=$1 ORDER BY seq`, nil},
		{&out.FleetConfigs, `SELECT * FROM fleet_configs WHERE tenant_id=$1`, []string{"llm_api_key"}},
		{&out.ConfigProfiles, `SELECT * FROM config_profiles WHERE tenant_id=$1 ORDER BY name`, []string{"llm_api_key"}},
		{&out.AgentGroups, `SELECT * FROM agent_groups WHERE tenant_id=$1 ORDER BY priority, name`, nil},
		{&out.AgentBulkOperations, `SELECT * FROM agent_bulk_operations WHERE tenant_id=$1 ORDER BY created_at DESC, operation_id`, nil},
		{&out.AgentBulkOperationItems, `SELECT * FROM agent_bulk_operation_items WHERE tenant_id=$1 ORDER BY operation_id, item_id`, nil},
		{&out.AgentQuarantines, `SELECT * FROM agent_quarantines WHERE tenant_id=$1 ORDER BY quarantined_at DESC, host_uuid`, nil},
		{&out.PluginRegistry, `SELECT * FROM plugin_registry WHERE tenant_id=$1 ORDER BY name, version DESC`, nil},
		{&out.AgentlessCredentials, `SELECT * FROM agentless_credentials WHERE tenant_id=$1 ORDER BY name, credential_id`, []string{"secret_ciphertext", "passphrase_ciphertext"}},
		{&out.AgentlessTargets, `SELECT * FROM agentless_targets WHERE tenant_id=$1 ORDER BY name, target_id`, nil},
		{&out.AgentlessSchedules, `SELECT * FROM agentless_schedules WHERE tenant_id=$1 ORDER BY name, schedule_id`, nil},
		{&out.AgentlessScanJobs, `SELECT * FROM agentless_scan_jobs WHERE tenant_id=$1 ORDER BY created_at DESC, job_id`, nil},
		{&out.OAuthClients, `SELECT * FROM oauth_clients WHERE tenant_id=$1 ORDER BY created_at DESC, client_id`, []string{"secret_hash"}},
		{&out.RetentionPolicies, `SELECT * FROM fleet_retention_policies WHERE tenant_id=$1`, nil},
		{&out.ComplianceExceptions, `SELECT * FROM compliance_exceptions WHERE tenant_id=$1 ORDER BY created_at`, nil},
		{&out.WavePlans, `SELECT * FROM wave_plans WHERE tenant_id=$1 ORDER BY created_at`, nil},
		{&out.Webhooks, `SELECT * FROM fleet_webhooks WHERE tenant_id=$1 ORDER BY created_at`, []string{"secret_token"}},
		{&out.NotificationRoutes, `SELECT * FROM notification_routes WHERE tenant_id=$1 ORDER BY created_at`, []string{"config"}},
		{&out.NotificationDeliveries, `SELECT * FROM notification_deliveries WHERE tenant_id=$1 ORDER BY created_at`, nil},
		{&out.ReportSchedules, `SELECT * FROM report_schedules WHERE tenant_id=$1 ORDER BY created_at DESC`, []string{"secret_token"}},
		{&out.CrisisPlans, `SELECT * FROM crisis_plans WHERE tenant_id=$1 ORDER BY created_at, plan_id`, nil},
		{&out.CrisisActions, `SELECT * FROM crisis_actions WHERE tenant_id=$1 ORDER BY plan_id, priority_rank, action_id`, nil},
		{&out.CrisisDrills, `SELECT * FROM crisis_drills WHERE tenant_id=$1 ORDER BY created_at DESC, drill_id`, nil},
		{&out.CrisisTriggerRules, `SELECT * FROM crisis_trigger_rules WHERE tenant_id=$1 ORDER BY created_at, rule_id`, nil},
		{&out.CrisisNarratives, `SELECT * FROM crisis_narratives WHERE tenant_id=$1 ORDER BY created_at, narrative_id`, nil},
		{&out.CrisisNarrativeRevisions, `SELECT * FROM crisis_narrative_revisions WHERE tenant_id=$1 ORDER BY narrative_id, revision_number`, nil},
	}
	for _, sec := range sections {
		raw, err := p.exportJSON(ctx, sec.sql, sec.strip, tenantID)
		if err != nil {
			return nil, fmt.Errorf("export tenant data: %w", err)
		}
		*sec.dst = raw
	}
	return out, nil
}

// PurgeTenantData erases a tenant's operational data in one transaction,
// returning per-table deleted row counts. The tenant row is retained with
// status='purged' and audit_logs are retained as the compliance/tamper-evident
// trail (the caller records the purge audit event after commit).
func (p *Postgres) PurgeTenantData(ctx context.Context, tenantID string) (map[string]int64, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	var legalHold bool
	if err := p.pool.QueryRow(ctx, `SELECT COALESCE((SELECT legal_hold FROM tenant_settings WHERE tenant_id=$1), false)`, tenantID).Scan(&legalHold); err != nil {
		return nil, err
	}
	if legalHold {
		return nil, ErrTenantLegalHold
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	tag, err := tx.Exec(ctx, `UPDATE tenants SET status='purged' WHERE tenant_id=$1`, tenantID)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, pgx.ErrNoRows
	}
	counts := map[string]int64{}
	del := func(name, q string) error {
		tag, err := tx.Exec(ctx, q, tenantID)
		if err != nil {
			return fmt.Errorf("purge %s: %w", name, err)
		}
		counts[name] = tag.RowsAffected()
		return nil
	}
	assetTenant := `SELECT host_uuid FROM assets WHERE tenant_id=$1`
	findingTenant := `SELECT cf.finding_id FROM crypto_findings cf JOIN assets a ON a.host_uuid=cf.host_uuid WHERE a.tenant_id=$1`
	scanTenant := `SELECT sr.scan_id FROM scan_runs sr JOIN assets a ON a.host_uuid=sr.host_uuid WHERE a.tenant_id=$1`
	steps := []struct{ name, sql string }{
		{"credential_overrides", `DELETE FROM credential_overrides WHERE username IN (SELECT username FROM local_users WHERE tenant_id=$1)`},
		{"ws_tickets", `DELETE FROM ws_tickets WHERE tenant=$1 OR username IN (SELECT username FROM local_users WHERE tenant_id=$1)`},
		{"llm_batch_items", `DELETE FROM llm_batch_items WHERE batch_id IN (SELECT batch_id FROM llm_batches WHERE tenant_id=$1)`},
		{"llm_batches", `DELETE FROM llm_batches WHERE tenant_id=$1`},
		{"llm_analysis_jobs", `DELETE FROM llm_analysis_jobs WHERE finding_id IN (` + findingTenant + `)`},
		{"finding_comments", `DELETE FROM finding_comments WHERE finding_id IN (` + findingTenant + `)`},
		{"finding_assignments", `DELETE FROM finding_assignments WHERE finding_id IN (` + findingTenant + `)`},
		{"finding_outcomes", `DELETE FROM finding_outcomes WHERE finding_id IN (` + findingTenant + `)`},
		{"finding_lifecycle_events", `DELETE FROM finding_lifecycle_events WHERE finding_id IN (` + findingTenant + `)`},
		{"finding_saved_views", `DELETE FROM finding_saved_views WHERE tenant_id=$1`},
		{"finding_baselines", `DELETE FROM finding_baselines WHERE tenant_id=$1`},
		{"scan_components", `DELETE FROM scan_components WHERE scan_id IN (` + scanTenant + `)`},
		{"finding_occurrences", `DELETE FROM finding_occurrences WHERE scan_id IN (` + scanTenant + `)`},
		{"telemetry_payloads", `DELETE FROM telemetry_payloads WHERE host_uuid IN (` + assetTenant + `)`},
		{"crypto_findings", `DELETE FROM crypto_findings WHERE host_uuid IN (` + assetTenant + `)`},
		{"scan_runs", `DELETE FROM scan_runs WHERE host_uuid IN (` + assetTenant + `)`},
		{"agent_commands", `DELETE FROM agent_commands WHERE host_uuid IN (` + assetTenant + `)`},
		{"agent_connection_sessions", `DELETE FROM agent_connection_sessions WHERE host_uuid IN (` + assetTenant + `)`},
		{"agent_diagnostics", `DELETE FROM agent_diagnostics WHERE host_uuid IN (` + assetTenant + `)`},
		{"agent_profile_mappings", `DELETE FROM agent_profile_mappings WHERE host_uuid IN (` + assetTenant + `)`},
		{"agent_progress_events", `DELETE FROM agent_progress_events WHERE host_uuid IN (` + assetTenant + `)`},
		{"agent_scan_configs", `DELETE FROM agent_scan_configs WHERE host_uuid IN (` + assetTenant + `)`},
		{"agility_metrics", `DELETE FROM agility_metrics WHERE host_uuid IN (` + assetTenant + `)`},
		{"migration_approvals", `DELETE FROM migration_approvals WHERE tenant_id=$1`},
		{"migration_transactions", `DELETE FROM migration_transactions WHERE host_uuid IN (` + assetTenant + `)`},
		{"tls_certificates", `DELETE FROM tls_certificates WHERE host_uuid IN (` + assetTenant + `)`},
		{"agent_credentials", `DELETE FROM agent_credentials WHERE tenant_id=$1`},
		{"export_jobs", `DELETE FROM export_jobs WHERE tenant_id=$1`},
		{"asset_metadata_history", `DELETE FROM asset_metadata_history WHERE host_uuid IN (` + assetTenant + `)`},
		{"asset_metadata", `DELETE FROM asset_metadata WHERE host_uuid IN (` + assetTenant + `)`},
		{"assets", `DELETE FROM assets WHERE tenant_id=$1`},
		{"webhook_deliveries", `DELETE FROM webhook_deliveries WHERE tenant_id=$1`},
		{"notification_deliveries", `DELETE FROM notification_deliveries WHERE tenant_id=$1`},
		{"notification_routes", `DELETE FROM notification_routes WHERE tenant_id=$1`},
		{"fleet_webhooks", `DELETE FROM fleet_webhooks WHERE tenant_id=$1`},
		{"compliance_exceptions", `DELETE FROM compliance_exceptions WHERE tenant_id=$1`},
		{"wave_plans", `DELETE FROM wave_plans WHERE tenant_id=$1`},
		{"agent_quarantines", `DELETE FROM agent_quarantines WHERE tenant_id=$1`},
		{"plugin_registry", `DELETE FROM plugin_registry WHERE tenant_id=$1`},
		{"agent_bulk_operation_items", `DELETE FROM agent_bulk_operation_items WHERE tenant_id=$1`},
		{"agentless_scan_jobs", `DELETE FROM agentless_scan_jobs WHERE tenant_id=$1`},
		{"agentless_schedules", `DELETE FROM agentless_schedules WHERE tenant_id=$1`},
		{"agentless_targets", `DELETE FROM agentless_targets WHERE tenant_id=$1`},
		{"agentless_credentials", `DELETE FROM agentless_credentials WHERE tenant_id=$1`},
		{"agent_bulk_operations", `DELETE FROM agent_bulk_operations WHERE tenant_id=$1`},
		{"agent_groups", `DELETE FROM agent_groups WHERE tenant_id=$1`},
		{"config_profiles", `DELETE FROM config_profiles WHERE tenant_id=$1`},
		{"fleet_configs", `DELETE FROM fleet_configs WHERE tenant_id=$1`},
		{"fleet_retention_policies", `DELETE FROM fleet_retention_policies WHERE tenant_id=$1`},
		{"agent_enrollment_tokens", `DELETE FROM agent_enrollment_tokens WHERE tenant_id=$1`},
		{"tenant_data_keys", `DELETE FROM tenant_data_keys WHERE tenant_id=$1`},
		{"tenant_llm_configs", `DELETE FROM tenant_llm_configs WHERE tenant_id=$1`},
		{"report_schedules", `DELETE FROM report_schedules WHERE tenant_id=$1`},
		{"tenant_policy_profiles", `DELETE FROM tenant_policy_profiles WHERE tenant_id=$1`},
		{"tenant_policy_revisions", `DELETE FROM tenant_policy_revisions WHERE tenant_id=$1`},
		{"tenant_policy_proposals", `DELETE FROM tenant_policy_proposals WHERE tenant_id=$1`},
		{"mitigation_windows", `DELETE FROM mitigation_windows WHERE tenant_id=$1`},
		{"risk_register_entries", `DELETE FROM risk_register_entries WHERE tenant_id=$1`},
		{"custom_dashboards", `DELETE FROM custom_dashboards WHERE tenant_id=$1`},
		{"case_sla_policies", `DELETE FROM case_sla_policies WHERE tenant_id=$1`},
		{"case_approval_policies", `DELETE FROM case_approval_policies WHERE tenant_id=$1`},
		{"case_approvals", `DELETE FROM case_approvals WHERE tenant_id=$1`},
		{"case_evidence", `DELETE FROM case_evidence WHERE tenant_id=$1`},
		{"case_comments", `DELETE FROM case_comments WHERE tenant_id=$1`},
		{"case_watchers", `DELETE FROM case_watchers WHERE tenant_id=$1`},
		{"case_assignment_rules", `DELETE FROM case_assignment_rules WHERE tenant_id=$1`},
		{"idempotency_keys", `DELETE FROM idempotency_keys WHERE tenant_id=$1`},
		{"migration_approval_policies", `DELETE FROM migration_approval_policies WHERE tenant_id=$1`},
		{"case_ticket_links", `DELETE FROM case_ticket_links WHERE tenant_id=$1`},
		{"soc_cases", `DELETE FROM soc_cases WHERE tenant_id=$1`},
		{"crisis_narrative_revisions", `DELETE FROM crisis_narrative_revisions WHERE tenant_id=$1`},
		{"crisis_narratives", `DELETE FROM crisis_narratives WHERE tenant_id=$1`},
		{"crisis_actions", `DELETE FROM crisis_actions WHERE tenant_id=$1`},
		{"crisis_plans", `DELETE FROM crisis_plans WHERE tenant_id=$1`},
		{"crisis_drills", `DELETE FROM crisis_drills WHERE tenant_id=$1`},
		{"crisis_trigger_rules", `DELETE FROM crisis_trigger_rules WHERE tenant_id=$1`},
		{"permission_groups", `DELETE FROM permission_groups WHERE tenant_id=$1`},
		{"departments", `DELETE FROM departments WHERE tenant_id=$1`},
		{"tenant_policy_state", `DELETE FROM tenant_policy_state WHERE tenant_id=$1`},
		{"tenant_readiness_configs", `DELETE FROM tenant_readiness_configs WHERE tenant_id=$1`},
		{"agent_update_policies", `DELETE FROM agent_update_policies WHERE tenant_id=$1`},
		{"tenant_oidc_configs", `DELETE FROM tenant_oidc_configs WHERE tenant_id=$1`},
		{"tenant_feature_flags", `DELETE FROM tenant_feature_flags WHERE tenant_id=$1`},
		{"tenant_settings", `DELETE FROM tenant_settings WHERE tenant_id=$1`},
		{"tenant_policy_git_configs", `DELETE FROM tenant_policy_git_configs WHERE tenant_id=$1`},
		{"tenant_ldap_configs", `DELETE FROM tenant_ldap_configs WHERE tenant_id=$1`},
		{"ldap_user_profiles", `DELETE FROM ldap_user_profiles WHERE tenant_id=$1`},
		{"tenant_cmdb_configs", `DELETE FROM tenant_cmdb_configs WHERE tenant_id=$1`},
		{"tenant_pki_certificates", `DELETE FROM tenant_pki_certificates WHERE tenant_id=$1`},
		{"tenant_pki_configs", `DELETE FROM tenant_pki_configs WHERE tenant_id=$1`},
		{"tenant_kms_keys", `DELETE FROM tenant_kms_keys WHERE tenant_id=$1`},
		{"tenant_kms_configs", `DELETE FROM tenant_kms_configs WHERE tenant_id=$1`},
		{"tenant_saml_configs", `DELETE FROM tenant_saml_configs WHERE tenant_id=$1`},
		{"saml_auth_states", `DELETE FROM saml_auth_states WHERE tenant_id=$1`},
		{"saml_identities", `DELETE FROM saml_identities WHERE tenant_id=$1`},
		{"oidc_auth_states", `DELETE FROM oidc_auth_states WHERE tenant_id=$1`},
		{"oidc_identities", `DELETE FROM oidc_identities WHERE tenant_id=$1`},
		{"scim_user_profiles", `DELETE FROM scim_user_profiles WHERE username IN (SELECT username FROM local_users WHERE tenant_id=$1)`},
		{"api_tokens", `DELETE FROM api_tokens WHERE tenant_id=$1`},
		{"oauth_clients", `DELETE FROM oauth_clients WHERE tenant_id=$1`},
		{"tenant_memberships", `DELETE FROM tenant_memberships WHERE tenant_id=$1 OR username IN (SELECT username FROM local_users WHERE tenant_id=$1)`},
		{"break_glass_accounts", `DELETE FROM break_glass_accounts WHERE tenant_id=$1 OR username IN (SELECT username FROM local_users WHERE tenant_id=$1)`},
		{"local_users", `DELETE FROM local_users WHERE tenant_id=$1`},
	}
	for _, step := range steps {
		if err := del(step.name, step.sql); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return counts, nil
}

func (p *Postgres) ListTenants(ctx context.Context) ([]Tenant, error) {
	rows, err := p.pool.Query(ctx,
		`SELECT tenant_id, name, status, created_at FROM tenants ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Tenant
	for rows.Next() {
		var t Tenant
		if err := rows.Scan(&t.TenantID, &t.Name, &t.Status, &t.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (p *Postgres) GetAgentDiagnostics(ctx context.Context, hostUUID string) (string, error) {
	var logs string
	err := p.pool.QueryRow(ctx, `SELECT logs FROM agent_diagnostics WHERE host_uuid = $1`, hostUUID).Scan(&logs)
	if err != nil {
		return "", nil
	}
	return logs, nil
}

func (p *Postgres) UpdateAgentDiagnostics(ctx context.Context, hostUUID, logs string) error {
	_, err := p.pool.Exec(ctx, `
INSERT INTO agent_diagnostics (host_uuid, logs, updated_at)
VALUES ($1, $2, now())
ON CONFLICT (host_uuid) DO UPDATE SET
  logs = EXCLUDED.logs,
  updated_at = now()`, hostUUID, logs)
	return err
}

func (p *Postgres) GetWebhooks(ctx context.Context, tenantID string) ([]Webhook, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	rows, err := p.pool.Query(ctx, `SELECT webhook_id, url, secret_token, active, tenant_id, created_at FROM fleet_webhooks WHERE tenant_id=$1 ORDER BY created_at DESC`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []Webhook
	for rows.Next() {
		var w Webhook
		var activeInt int
		if err := rows.Scan(&w.WebhookID, &w.URL, &w.SecretToken, &activeInt, &w.TenantID, &w.CreatedAt); err != nil {
			return nil, err
		}
		w.Active = activeInt == 1
		list = append(list, w)
	}
	return list, nil
}

func (p *Postgres) InsertWebhook(ctx context.Context, wh *Webhook) error {
	if wh.WebhookID == "" {
		wh.WebhookID = uuid.NewString()
	}
	if wh.TenantID == "" {
		wh.TenantID = "default"
	}
	activeInt := 0
	if wh.Active {
		activeInt = 1
	}
	_, err := p.pool.Exec(ctx, `INSERT INTO fleet_webhooks (webhook_id, url, secret_token, active, tenant_id) VALUES ($1, $2, $3, $4, $5)`, wh.WebhookID, wh.URL, wh.SecretToken, activeInt, wh.TenantID)
	return err
}

func (p *Postgres) DeleteWebhook(ctx context.Context, webhookID, tenantID string) error {
	if tenantID == "" {
		tenantID = "default"
	}
	_, err := p.pool.Exec(ctx, `DELETE FROM fleet_webhooks WHERE webhook_id = $1 AND tenant_id = $2`, webhookID, tenantID)
	return err
}

// GetWebhookByID loads one webhook including its signing secret for delivery
// workers; callers must never serialize the returned record to API clients.
func (p *Postgres) GetWebhookByID(ctx context.Context, webhookID string) (*Webhook, error) {
	var w Webhook
	var activeInt int
	err := p.pool.QueryRow(ctx, `SELECT webhook_id, url, secret_token, active, tenant_id, created_at
FROM fleet_webhooks WHERE webhook_id = $1`, webhookID).Scan(
		&w.WebhookID, &w.URL, &w.SecretToken, &activeInt, &w.TenantID, &w.CreatedAt)
	if err != nil {
		return nil, err
	}
	w.Active = activeInt == 1
	return &w, nil
}

func (p *Postgres) InsertWebhookDelivery(ctx context.Context, d *WebhookDelivery) error {
	if d == nil {
		return errors.New("nil webhook delivery")
	}
	if d.DeliveryID == "" {
		d.DeliveryID = uuid.NewString()
	}
	if d.TenantID == "" {
		d.TenantID = "default"
	}
	if d.Status == "" {
		d.Status = "pending"
	}
	payload := d.Payload
	if len(payload) == 0 {
		payload = json.RawMessage(`{}`)
	}
	var next *time.Time
	if d.NextAttemptAt != nil {
		next = d.NextAttemptAt
	} else if d.Status == "pending" || d.Status == "retrying" {
		now := time.Now()
		next = &now
	}
	err := p.pool.QueryRow(ctx, `INSERT INTO webhook_deliveries
(delivery_id, webhook_id, tenant_id, event_type, event_id, payload, status, next_attempt_at)
VALUES ($1,$2,$3,$4,$5,$6::jsonb,$7,$8)
RETURNING created_at, updated_at`,
		d.DeliveryID, d.WebhookID, d.TenantID, d.EventType, d.EventID, []byte(payload), d.Status, next).
		Scan(&d.CreatedAt, &d.UpdatedAt)
	return err
}

const webhookDeliveryColumns = `delivery_id, webhook_id, tenant_id, event_type, event_id,
  status, attempts, last_http_status, last_error, next_attempt_at, delivered_at, created_at, updated_at`

func scanWebhookDelivery(sc rowScanner, withPayload bool) (*WebhookDelivery, error) {
	var d WebhookDelivery
	var raw []byte
	var err error
	if withPayload {
		err = sc.Scan(&d.DeliveryID, &d.WebhookID, &d.TenantID, &d.EventType, &d.EventID,
			&raw, &d.Status, &d.Attempts, &d.LastHTTPStatus, &d.LastError,
			&d.NextAttemptAt, &d.DeliveredAt, &d.CreatedAt, &d.UpdatedAt)
	} else {
		err = sc.Scan(&d.DeliveryID, &d.WebhookID, &d.TenantID, &d.EventType, &d.EventID,
			&d.Status, &d.Attempts, &d.LastHTTPStatus, &d.LastError,
			&d.NextAttemptAt, &d.DeliveredAt, &d.CreatedAt, &d.UpdatedAt)
	}
	if err != nil {
		return nil, err
	}
	if withPayload && len(raw) > 0 {
		d.Payload = json.RawMessage(raw)
	}
	return &d, nil
}

func (p *Postgres) GetWebhookDelivery(ctx context.Context, tenantID, deliveryID string) (*WebhookDelivery, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	row := p.pool.QueryRow(ctx, `SELECT delivery_id, webhook_id, tenant_id, event_type, event_id, payload,
  status, attempts, last_http_status, last_error, next_attempt_at, delivered_at, created_at, updated_at
FROM webhook_deliveries WHERE tenant_id=$1 AND delivery_id=$2`, tenantID, deliveryID)
	return scanWebhookDelivery(row, true)
}

func (p *Postgres) ListWebhookDeliveries(ctx context.Context, tenantID, status, webhookID string, limit int, cursor *DeliveryCursor) ([]WebhookDelivery, int64, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	baseArgs := []any{tenantID}
	baseWhere := " WHERE tenant_id=$1"
	if status != "" {
		baseArgs = append(baseArgs, status)
		baseWhere += " AND status=$" + fmt.Sprint(len(baseArgs))
	}
	if webhookID != "" {
		baseArgs = append(baseArgs, webhookID)
		baseWhere += " AND webhook_id=$" + fmt.Sprint(len(baseArgs))
	}
	var total int64
	if err := p.pool.QueryRow(ctx, `SELECT count(*) FROM webhook_deliveries`+baseWhere, baseArgs...).Scan(&total); err != nil {
		return nil, 0, err
	}
	args := append([]any{}, baseArgs...)
	where := baseWhere
	if cursor != nil && !cursor.CreatedAt.IsZero() && cursor.DeliveryID != "" {
		args = append(args, cursor.CreatedAt, cursor.DeliveryID)
		where += fmt.Sprintf(" AND (created_at, delivery_id) < ($%d::timestamptz, $%d)", len(args)-1, len(args))
	}
	args = append(args, limit)
	rows, err := p.pool.Query(ctx, `SELECT `+webhookDeliveryColumns+`
FROM webhook_deliveries`+where+` ORDER BY created_at DESC, delivery_id DESC LIMIT $`+fmt.Sprint(len(args)), args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []WebhookDelivery{}
	for rows.Next() {
		d, err := scanWebhookDelivery(rows, false)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, *d)
	}
	return out, total, rows.Err()
}

// ClaimDueWebhookDeliveries atomically leases due deliveries across replicas
// with SKIP LOCKED. A delivery stuck in 'delivering' for five minutes is
// reclaimed so a crashed worker does not strand it.
func (p *Postgres) ClaimDueWebhookDeliveries(ctx context.Context, limit int) ([]WebhookDelivery, error) {
	if limit <= 0 || limit > 50 {
		limit = 10
	}
	rows, err := p.pool.Query(ctx, `WITH due AS (
  SELECT delivery_id FROM webhook_deliveries
  WHERE (
          (status IN ('pending','retrying') AND (next_attempt_at IS NULL OR next_attempt_at <= now()))
          OR (status='delivering' AND updated_at < now() - interval '5 minutes')
        )
  ORDER BY created_at ASC, delivery_id ASC
  LIMIT $1
  FOR UPDATE SKIP LOCKED
)
UPDATE webhook_deliveries d
SET status='delivering', updated_at=now()
FROM due WHERE d.delivery_id=due.delivery_id
RETURNING d.delivery_id, d.webhook_id, d.tenant_id, d.event_type, d.event_id, d.payload,
          d.status, d.attempts, d.last_http_status, d.last_error,
          d.next_attempt_at, d.delivered_at, d.created_at, d.updated_at`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []WebhookDelivery
	for rows.Next() {
		var d WebhookDelivery
		var raw []byte
		if err := rows.Scan(&d.DeliveryID, &d.WebhookID, &d.TenantID, &d.EventType, &d.EventID,
			&raw, &d.Status, &d.Attempts, &d.LastHTTPStatus, &d.LastError,
			&d.NextAttemptAt, &d.DeliveredAt, &d.CreatedAt, &d.UpdatedAt); err != nil {
			return nil, err
		}
		d.Payload = json.RawMessage(raw)
		out = append(out, d)
	}
	return out, rows.Err()
}

// RecordWebhookDeliveryResult stores the outcome of one delivery attempt and
// increments attempts for terminal/retry outcomes.
func (p *Postgres) RecordWebhookDeliveryResult(ctx context.Context, deliveryID, status string, httpStatus int, errMsg string, nextAttemptAt *time.Time) error {
	_, err := p.pool.Exec(ctx, `UPDATE webhook_deliveries
SET status=$2,
    attempts=attempts + CASE WHEN $2 IN ('delivered','retrying','dlq') THEN 1 ELSE 0 END,
    last_http_status=$3, last_error=$4, next_attempt_at=$5,
    delivered_at=CASE WHEN $2='delivered' THEN now() ELSE delivered_at END,
    updated_at=now()
WHERE delivery_id=$1`, deliveryID, status, httpStatus, errMsg, nextAttemptAt)
	return err
}

// RetryWebhookDelivery resets a tenant delivery for operator redrive. Globally
// invoked workers then pick it up on the next poll.
func (p *Postgres) RetryWebhookDelivery(ctx context.Context, tenantID, deliveryID string) (*WebhookDelivery, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	tag, err := p.pool.Exec(ctx, `UPDATE webhook_deliveries
SET status='pending', attempts=0, last_http_status=0, last_error='',
    next_attempt_at=now(), delivered_at=NULL, updated_at=now()
WHERE tenant_id=$1 AND delivery_id=$2 AND status <> 'delivered'`, tenantID, deliveryID)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, pgx.ErrNoRows
	}
	return p.GetWebhookDelivery(ctx, tenantID, deliveryID)
}

func (p *Postgres) PruneWebhookDeliveries(ctx context.Context, before time.Time) error {
	_, err := p.pool.Exec(ctx, `DELETE FROM webhook_deliveries
WHERE status IN ('delivered','dlq') AND updated_at < $1`, before)
	return err
}

const notificationRouteColumns = `route_id, tenant_id, name, channel, target, config, min_severity, dedup_minutes, quiet_start, quiet_end, enabled, created_by, created_at, updated_at`

type rowScanner interface {
	Scan(dest ...any) error
}

func scanNotificationRoute(sc rowScanner) (*NotificationRoute, error) {
	var r NotificationRoute
	var raw []byte
	if err := sc.Scan(&r.RouteID, &r.TenantID, &r.Name, &r.Channel, &r.Target, &raw, &r.MinSeverity, &r.DedupMinutes, &r.QuietStart, &r.QuietEnd, &r.Enabled, &r.CreatedBy, &r.CreatedAt, &r.UpdatedAt); err != nil {
		return nil, err
	}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &r.Config)
	}
	if r.Config == nil {
		r.Config = map[string]string{}
	}
	return &r, nil
}

func (p *Postgres) ListNotificationRoutes(ctx context.Context, tenantID string) ([]NotificationRoute, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	rows, err := p.pool.Query(ctx, `SELECT `+notificationRouteColumns+` FROM notification_routes WHERE tenant_id=$1 ORDER BY created_at DESC`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []NotificationRoute
	for rows.Next() {
		r, err := scanNotificationRoute(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *r)
	}
	return out, rows.Err()
}

func (p *Postgres) GetNotificationRoute(ctx context.Context, tenantID, routeID string) (*NotificationRoute, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	r, err := scanNotificationRoute(p.pool.QueryRow(ctx, `SELECT `+notificationRouteColumns+` FROM notification_routes WHERE route_id=$1 AND tenant_id=$2`, routeID, tenantID))
	if err != nil {
		return nil, err
	}
	return r, nil
}

func (p *Postgres) InsertNotificationRoute(ctx context.Context, route *NotificationRoute) error {
	if route.RouteID == "" {
		route.RouteID = uuid.NewString()
	}
	if route.TenantID == "" {
		route.TenantID = "default"
	}
	if route.Config == nil {
		route.Config = map[string]string{}
	}
	if route.MinSeverity <= 0 {
		route.MinSeverity = 5
	}
	raw, err := json.Marshal(route.Config)
	if err != nil {
		return err
	}
	return p.pool.QueryRow(ctx, `INSERT INTO notification_routes
(route_id, tenant_id, name, channel, target, config, min_severity, dedup_minutes, quiet_start, quiet_end, enabled, created_by)
VALUES ($1,$2,$3,$4,$5,$6::jsonb,$7,$8,$9,$10,$11,$12)
RETURNING created_at, updated_at`,
		route.RouteID, route.TenantID, route.Name, route.Channel, route.Target, string(raw), route.MinSeverity, route.DedupMinutes, route.QuietStart, route.QuietEnd, route.Enabled, route.CreatedBy).Scan(&route.CreatedAt, &route.UpdatedAt)
}

func (p *Postgres) UpdateNotificationRoute(ctx context.Context, route *NotificationRoute) error {
	if route.TenantID == "" {
		route.TenantID = "default"
	}
	if route.Config == nil {
		route.Config = map[string]string{}
	}
	raw, err := json.Marshal(route.Config)
	if err != nil {
		return err
	}
	tag, err := p.pool.Exec(ctx, `UPDATE notification_routes
SET name=$3, channel=$4, target=$5, config=$6::jsonb, min_severity=$7, dedup_minutes=$8, quiet_start=$9, quiet_end=$10, enabled=$11, updated_at=now()
WHERE route_id=$1 AND tenant_id=$2`,
		route.RouteID, route.TenantID, route.Name, route.Channel, route.Target, string(raw), route.MinSeverity, route.DedupMinutes, route.QuietStart, route.QuietEnd, route.Enabled)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return pgx.ErrNoRows
	}
	return nil
}

func (p *Postgres) DeleteNotificationRoute(ctx context.Context, tenantID, routeID string) error {
	if tenantID == "" {
		tenantID = "default"
	}
	_, err := p.pool.Exec(ctx, `DELETE FROM notification_routes WHERE route_id=$1 AND tenant_id=$2`, routeID, tenantID)
	return err
}

func (p *Postgres) InsertNotificationDelivery(ctx context.Context, d *NotificationDelivery) error {
	if d.DeliveryID == "" {
		d.DeliveryID = uuid.NewString()
	}
	if d.Status == "" {
		d.Status = "pending"
	}
	if d.TenantID == "" {
		d.TenantID = "default"
	}
	if len(d.Payload) == 0 {
		d.Payload = []byte("{}")
	}
	return p.pool.QueryRow(ctx, `INSERT INTO notification_deliveries
(delivery_id, route_id, tenant_id, finding_id, host_uuid, channel, severity, subject, status, attempts, last_error, next_attempt_at, payload)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13::jsonb)
RETURNING created_at`,
		d.DeliveryID, d.RouteID, d.TenantID, d.FindingID, d.HostUUID, d.Channel, d.Severity, d.Subject, d.Status, d.Attempts, d.LastError, d.NextAttemptAt, string(d.Payload)).Scan(&d.CreatedAt)
}

// RecordNotificationDeliveryAttempt stores the outcome of one delivery attempt
// (or retry scheduling): attempts is incremented, next_attempt_at/last_error are
// updated, and delivered_at is stamped when delivered.
func (p *Postgres) RecordNotificationDeliveryAttempt(ctx context.Context, deliveryID, status, lastError string, nextAttemptAt *time.Time, delivered bool) error {
	_, err := p.pool.Exec(ctx, `UPDATE notification_deliveries
SET status=$2,
    attempts=attempts+1,
    last_error=$3,
    next_attempt_at=$4,
    delivered_at=CASE WHEN $5 THEN now() ELSE delivered_at END
WHERE delivery_id=$1`, deliveryID, status, lastError, nextAttemptAt, delivered)
	return err
}

func (p *Postgres) RecentNotificationDelivery(ctx context.Context, routeID, findingID string, since time.Time) (bool, error) {
	if findingID == "" {
		return false, nil
	}
	var exists bool
	err := p.pool.QueryRow(ctx, `SELECT EXISTS (
  SELECT 1 FROM notification_deliveries
  WHERE route_id=$1 AND finding_id=$2 AND created_at >= $3 AND status <> 'skipped_dedup'
)`, routeID, findingID, since).Scan(&exists)
	return exists, err
}

func scanNotificationDelivery(sc rowScanner) (*NotificationDelivery, error) {
	var d NotificationDelivery
	var payload []byte
	if err := sc.Scan(&d.DeliveryID, &d.RouteID, &d.TenantID, &d.FindingID, &d.HostUUID, &d.Channel, &d.Severity, &d.Subject, &d.Status, &d.Attempts, &d.LastError, &d.NextAttemptAt, &d.Payload, &d.CreatedAt, &d.DeliveredAt); err != nil {
		return nil, err
	}
	d.Payload = payload
	return &d, nil
}

const notificationDeliveryColumns = `delivery_id, route_id, tenant_id, finding_id, host_uuid, channel, severity, subject, status, attempts, last_error, next_attempt_at, payload, created_at, delivered_at`

func (p *Postgres) ListNotificationDeliveries(ctx context.Context, tenantID, routeID string, limit int, cursor *DeliveryCursor) ([]NotificationDelivery, int64, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	baseArgs := []any{tenantID}
	baseWhere := ` WHERE tenant_id=$1`
	if routeID != "" {
		baseArgs = append(baseArgs, routeID)
		baseWhere += fmt.Sprintf(` AND route_id=$%d`, len(baseArgs))
	}
	var total int64
	if err := p.pool.QueryRow(ctx, `SELECT count(*) FROM notification_deliveries`+baseWhere, baseArgs...).Scan(&total); err != nil {
		return nil, 0, err
	}
	args := append([]any{}, baseArgs...)
	where := baseWhere
	if cursor != nil && !cursor.CreatedAt.IsZero() && cursor.DeliveryID != "" {
		args = append(args, cursor.CreatedAt, cursor.DeliveryID)
		where += fmt.Sprintf(` AND (created_at, delivery_id) < ($%d::timestamptz, $%d)`, len(args)-1, len(args))
	}
	args = append(args, limit)
	query := `SELECT ` + notificationDeliveryColumns + ` FROM notification_deliveries` + where +
		` ORDER BY created_at DESC, delivery_id DESC LIMIT $` + fmt.Sprint(len(args))
	rows, err := p.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []NotificationDelivery
	for rows.Next() {
		d, err := scanNotificationDelivery(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, *d)
	}
	return out, total, rows.Err()
}

// ListDueNotificationDeliveries atomically claims up to limit due pending/retrying
// deliveries across replicas using FOR UPDATE SKIP LOCKED. Claimed rows have
// next_attempt_at pushed 5 minutes ahead (so another replica will not double-send
// and a crashed worker's claims become due again); the processing worker then
// records the real outcome via RecordNotificationDeliveryAttempt.
func (p *Postgres) ListDueNotificationDeliveries(ctx context.Context, limit int) ([]NotificationDelivery, error) {
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	rows, err := p.pool.Query(ctx, `
WITH due AS (
  SELECT delivery_id FROM notification_deliveries
  WHERE status IN ('pending','retrying') AND next_attempt_at IS NOT NULL AND next_attempt_at <= now()
  ORDER BY next_attempt_at
  LIMIT $1
  FOR UPDATE SKIP LOCKED
)
UPDATE notification_deliveries d SET next_attempt_at = now() + interval '5 minutes'
FROM due WHERE d.delivery_id = due.delivery_id
RETURNING d.delivery_id, d.route_id, d.tenant_id, d.finding_id, d.host_uuid, d.channel, d.severity, d.subject, d.status, d.attempts, d.last_error, d.next_attempt_at, d.payload, d.created_at, d.delivered_at`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []NotificationDelivery
	for rows.Next() {
		d, err := scanNotificationDelivery(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *d)
	}
	return out, rows.Err()
}

func (p *Postgres) GetRetentionPolicy(ctx context.Context) (*RetentionPolicy, error) {
	return p.GetRetentionPolicyForTenant(ctx, "default")
}

func (p *Postgres) UpdateRetentionPolicy(ctx context.Context, rp *RetentionPolicy) error {
	return p.UpdateRetentionPolicyForTenant(ctx, "default", rp)
}

func (p *Postgres) GetRetentionPolicyForTenant(ctx context.Context, tenantID string) (*RetentionPolicy, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	var rp RetentionPolicy
	var autoPurgeInt int
	err := p.pool.QueryRow(ctx, `SELECT policy_key, tenant_id, retention_days, auto_purge, updated_at FROM fleet_retention_policies WHERE tenant_id=$1 LIMIT 1`, tenantID).
		Scan(&rp.PolicyKey, &rp.TenantID, &rp.RetentionDays, &autoPurgeInt, &rp.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		_, _ = p.pool.Exec(ctx, `INSERT INTO fleet_retention_policies (policy_key, tenant_id, retention_days, auto_purge) VALUES ($1, $2, 90, 1) ON CONFLICT (tenant_id) DO NOTHING`, "ret:"+tenantID, tenantID)
		err = p.pool.QueryRow(ctx, `SELECT policy_key, tenant_id, retention_days, auto_purge, updated_at FROM fleet_retention_policies WHERE tenant_id=$1 LIMIT 1`, tenantID).
			Scan(&rp.PolicyKey, &rp.TenantID, &rp.RetentionDays, &autoPurgeInt, &rp.UpdatedAt)
	}
	if err != nil {
		return nil, err
	}
	rp.AutoPurge = autoPurgeInt == 1
	return &rp, nil
}

func (p *Postgres) UpdateRetentionPolicyForTenant(ctx context.Context, tenantID string, rp *RetentionPolicy) error {
	if tenantID == "" {
		tenantID = "default"
	}
	autoPurgeInt := 0
	if rp.AutoPurge {
		autoPurgeInt = 1
	}
	rp.TenantID = tenantID
	if rp.PolicyKey == "" {
		rp.PolicyKey = "ret:" + tenantID
	}
	_, err := p.pool.Exec(ctx, `
INSERT INTO fleet_retention_policies (policy_key, tenant_id, retention_days, auto_purge, updated_at)
VALUES ($1, $2, $3, $4, now())
ON CONFLICT (tenant_id) DO UPDATE SET
  retention_days = EXCLUDED.retention_days,
  auto_purge = EXCLUDED.auto_purge,
  updated_at = now()`, rp.PolicyKey, tenantID, rp.RetentionDays, autoPurgeInt)
	return err
}

// GetReadinessConfig returns the tenant's readiness scoring config, falling back
// to canonical readiness-v2 defaults when the tenant has not customized it.
func (p *Postgres) GetReadinessConfig(ctx context.Context, tenantID string) (*readiness.Config, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	cfg := readiness.DefaultConfig()
	cfg.TenantID = tenantID
	var updatedBy string
	var updatedAt time.Time
	err := p.pool.QueryRow(ctx, `SELECT formula_version, critical_penalty, high_penalty, medium_penalty, low_penalty,
  stalled_penalty, remediation_bonus_max, grace_period_days, updated_by, updated_at
FROM tenant_readiness_configs WHERE tenant_id=$1`, tenantID).Scan(
		&cfg.FormulaVersion, &cfg.CriticalPenalty, &cfg.HighPenalty, &cfg.MediumPenalty, &cfg.LowPenalty,
		&cfg.StalledPenalty, &cfg.RemediationBonusMax, &cfg.GracePeriodDays, &updatedBy, &updatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return &cfg, nil
	}
	if err != nil {
		return nil, err
	}
	cfg.UpdatedBy = updatedBy
	cfg.UpdatedAt = updatedAt
	return &cfg, nil
}

// UpdateReadinessConfig upserts a tenant's readiness scoring config.
func (p *Postgres) UpdateReadinessConfig(ctx context.Context, tenantID string, cfg *readiness.Config, updatedBy string) error {
	if tenantID == "" {
		tenantID = "default"
	}
	if cfg.FormulaVersion == "" {
		cfg.FormulaVersion = readiness.FormulaVersion
	}
	if err := readiness.Validate(*cfg); err != nil {
		return err
	}
	err := p.pool.QueryRow(ctx, `INSERT INTO tenant_readiness_configs
(tenant_id, formula_version, critical_penalty, high_penalty, medium_penalty, low_penalty,
 stalled_penalty, remediation_bonus_max, grace_period_days, updated_by, updated_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,now())
ON CONFLICT (tenant_id) DO UPDATE SET
  formula_version=EXCLUDED.formula_version,
  critical_penalty=EXCLUDED.critical_penalty,
  high_penalty=EXCLUDED.high_penalty,
  medium_penalty=EXCLUDED.medium_penalty,
  low_penalty=EXCLUDED.low_penalty,
  stalled_penalty=EXCLUDED.stalled_penalty,
  remediation_bonus_max=EXCLUDED.remediation_bonus_max,
  grace_period_days=EXCLUDED.grace_period_days,
  updated_by=EXCLUDED.updated_by,
  updated_at=now()
RETURNING updated_at`,
		tenantID, cfg.FormulaVersion, cfg.CriticalPenalty, cfg.HighPenalty, cfg.MediumPenalty, cfg.LowPenalty,
		cfg.StalledPenalty, cfg.RemediationBonusMax, cfg.GracePeriodDays, updatedBy).Scan(&cfg.UpdatedAt)
	if err != nil {
		return err
	}
	cfg.TenantID = tenantID
	cfg.UpdatedBy = updatedBy
	return nil
}

// GetOIDCConfig returns the tenant's OIDC provider config (pgx.ErrNoRows if unset).
func (p *Postgres) GetOIDCConfig(ctx context.Context, tenantID string) (*oidc.Config, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	cfg := oidc.DefaultConfig()
	cfg.TenantID = tenantID
	var scopes, domains, updatedBy string
	var updatedAt time.Time
	err := p.pool.QueryRow(ctx, `SELECT enabled, issuer_url, client_id, client_secret, redirect_url, scopes,
  allowed_domains, group_claim, admin_group, operator_group, default_role, updated_by, updated_at
FROM tenant_oidc_configs WHERE tenant_id=$1`, tenantID).Scan(
		&cfg.Enabled, &cfg.IssuerURL, &cfg.ClientID, &cfg.ClientSecret, &cfg.RedirectURL, &scopes,
		&domains, &cfg.GroupClaim, &cfg.AdminGroup, &cfg.OperatorGroup, &cfg.DefaultRole, &updatedBy, &updatedAt)
	if err != nil {
		return nil, err
	}
	cfg.Scopes = strings.Fields(scopes)
	if len(cfg.Scopes) == 0 {
		cfg.Scopes = []string{"openid", "profile", "email"}
	}
	for _, d := range strings.Split(domains, ",") {
		if d = strings.TrimSpace(d); d != "" {
			cfg.AllowedDomains = append(cfg.AllowedDomains, d)
		}
	}
	if cfg.GroupClaim == "" {
		cfg.GroupClaim = "groups"
	}
	if cfg.DefaultRole == "" {
		cfg.DefaultRole = "viewer"
	}
	cfg.UpdatedBy = updatedBy
	cfg.UpdatedAt = updatedAt
	return &cfg, nil
}

// UpdateOIDCConfig upserts a tenant's OIDC provider configuration.
func (p *Postgres) UpdateOIDCConfig(ctx context.Context, tenantID string, cfg *oidc.Config, updatedBy string) error {
	if tenantID == "" {
		tenantID = "default"
	}
	if err := oidc.ValidateConfig(*cfg); err != nil {
		return err
	}
	scopes := cfg.Scopes
	if len(scopes) == 0 {
		scopes = []string{"openid", "profile", "email"}
	}
	domains := make([]string, 0, len(cfg.AllowedDomains))
	for _, d := range cfg.AllowedDomains {
		if d = strings.TrimSpace(d); d != "" {
			domains = append(domains, strings.ToLower(d))
		}
	}
	groupClaim := cfg.GroupClaim
	if groupClaim == "" {
		groupClaim = "groups"
	}
	defaultRole := cfg.DefaultRole
	if defaultRole == "" {
		defaultRole = "viewer"
	}
	err := p.pool.QueryRow(ctx, `INSERT INTO tenant_oidc_configs
(tenant_id, enabled, issuer_url, client_id, client_secret, redirect_url, scopes, allowed_domains,
 group_claim, admin_group, operator_group, default_role, updated_by, updated_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,now())
ON CONFLICT (tenant_id) DO UPDATE SET
  enabled=EXCLUDED.enabled,
  issuer_url=EXCLUDED.issuer_url,
  client_id=EXCLUDED.client_id,
  client_secret=EXCLUDED.client_secret,
  redirect_url=EXCLUDED.redirect_url,
  scopes=EXCLUDED.scopes,
  allowed_domains=EXCLUDED.allowed_domains,
  group_claim=EXCLUDED.group_claim,
  admin_group=EXCLUDED.admin_group,
  operator_group=EXCLUDED.operator_group,
  default_role=EXCLUDED.default_role,
  updated_by=EXCLUDED.updated_by,
  updated_at=now()
RETURNING updated_at`,
		tenantID, cfg.Enabled, cfg.IssuerURL, cfg.ClientID, cfg.ClientSecret, cfg.RedirectURL,
		strings.Join(scopes, " "), strings.Join(domains, ","), groupClaim, cfg.AdminGroup,
		cfg.OperatorGroup, defaultRole, updatedBy).Scan(&cfg.UpdatedAt)
	if err != nil {
		return err
	}
	cfg.TenantID = tenantID
	cfg.Scopes = scopes
	cfg.AllowedDomains = domains
	cfg.GroupClaim = groupClaim
	cfg.DefaultRole = defaultRole
	cfg.UpdatedBy = updatedBy
	return nil
}

func (p *Postgres) DeleteOIDCConfig(ctx context.Context, tenantID string) error {
	if tenantID == "" {
		tenantID = "default"
	}
	_, err := p.pool.Exec(ctx, `DELETE FROM tenant_oidc_configs WHERE tenant_id=$1`, tenantID)
	return err
}

// CreateOIDCAuthState stores a single-use OIDC authorization state.
func (p *Postgres) CreateOIDCAuthState(ctx context.Context, state *OIDCAuthState) error {
	if state == nil || state.StateHash == "" || state.TenantID == "" {
		return fmt.Errorf("invalid OIDC auth state")
	}
	_, _ = p.pool.Exec(ctx, `DELETE FROM oidc_auth_states WHERE expires_at < now()`)
	_, err := p.pool.Exec(ctx, `INSERT INTO oidc_auth_states (state_hash, tenant_id, code_verifier, nonce, redirect_uri, expires_at)
VALUES ($1,$2,$3,$4,$5,$6)`, state.StateHash, state.TenantID, state.CodeVerifier, state.Nonce, state.RedirectURI, state.ExpiresAt)
	return err
}

// ConsumeOIDCAuthState atomically fetches and deletes an authorization state.
func (p *Postgres) ConsumeOIDCAuthState(ctx context.Context, stateHash string, now time.Time) (*OIDCAuthState, error) {
	if stateHash == "" {
		return nil, pgx.ErrNoRows
	}
	state := &OIDCAuthState{StateHash: stateHash}
	err := p.pool.QueryRow(ctx, `DELETE FROM oidc_auth_states WHERE state_hash=$1
RETURNING tenant_id, code_verifier, nonce, redirect_uri, expires_at`, stateHash).Scan(
		&state.TenantID, &state.CodeVerifier, &state.Nonce, &state.RedirectURI, &state.ExpiresAt)
	if err != nil {
		return nil, err
	}
	if !state.ExpiresAt.After(now) {
		return nil, pgx.ErrNoRows
	}
	return state, nil
}

func sanitizeSSOUsernameBase(raw string) string {
	raw = strings.ToLower(strings.TrimSpace(raw))
	var b strings.Builder
	for _, r := range raw {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
			b.WriteRune(r)
		case r == ' ' || r == '@' || r == '+':
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), ".-_")
	if len(out) > 48 {
		out = out[:48]
	}
	return out
}

// ProvisionOIDCUser maps an OIDC identity to a local user via JIT provisioning
// and refreshes role/login metadata on subsequent logins.
func (p *Postgres) ProvisionOIDCUser(ctx context.Context, tenantID, issuer, subject, email, displayName, role string) (*LocalUser, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	switch role {
	case "viewer", "operator", "admin":
	default:
		role = "viewer"
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)

	user := &LocalUser{}
	err = tx.QueryRow(ctx, `SELECT u.user_id, u.username, u.password_hash, u.role, u.tenant_id, u.status,
  u.mfa_secret, u.mfa_enabled, u.failed_attempts, u.locked_until, u.last_login_at, u.created_at, u.updated_at
FROM oidc_identities i JOIN local_users u ON u.user_id=i.user_id
WHERE i.tenant_id=$1 AND i.issuer=$2 AND i.subject=$3`, tenantID, issuer, subject).Scan(
		&user.UserID, &user.Username, &user.PasswordHash, &user.Role, &user.TenantID, &user.Status,
		&user.MFASecret, &user.MFAEnabled, &user.FailedAttempts, &user.LockedUntil, &user.LastLoginAt, &user.CreatedAt, &user.UpdatedAt)
	if err == nil {
		if _, err := tx.Exec(ctx, `UPDATE oidc_identities SET email=$4, updated_at=now(), last_login_at=now()
WHERE tenant_id=$1 AND issuer=$2 AND subject=$3`, tenantID, issuer, subject, email); err != nil {
			return nil, err
		}
		if _, err := tx.Exec(ctx, `UPDATE local_users SET role=$2, last_login_at=now(), updated_at=now() WHERE user_id=$1`, user.UserID, role); err != nil {
			return nil, err
		}
		if err := tx.Commit(ctx); err != nil {
			return nil, err
		}
		user.Role = role
		return user, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}

	base := sanitizeSSOUsernameBase(email)
	if at := strings.Index(email, "@"); at > 0 {
		base = sanitizeSSOUsernameBase(email[:at])
	}
	if base == "" {
		base = sanitizeSSOUsernameBase(displayName)
	}
	if base == "" {
		base = "sso"
	}
	sum := sha256.Sum256([]byte(issuer + "\x00" + subject))
	base = base + "-" + hex.EncodeToString(sum[:5])
	for attempt := 0; attempt < 5; attempt++ {
		username := base
		if attempt > 0 {
			username = base + "-" + uuid.NewString()[:6]
		}
		userID := uuid.NewString()
		created := &LocalUser{}
		err := tx.QueryRow(ctx, `INSERT INTO local_users (user_id, username, password_hash, role, tenant_id, status)
VALUES ($1,$2,'!sso',$3,$4,'active')
ON CONFLICT (username) DO NOTHING
RETURNING created_at, updated_at`, userID, username, role, tenantID).Scan(&created.CreatedAt, &created.UpdatedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO oidc_identities (tenant_id, issuer, subject, user_id, email, last_login_at)
VALUES ($1,$2,$3,$4,$5,now())`, tenantID, issuer, subject, userID, email); err != nil {
			return nil, err
		}
		if err := tx.Commit(ctx); err != nil {
			return nil, err
		}
		created.UserID = userID
		created.Username = username
		created.PasswordHash = "!sso"
		created.Role = role
		created.TenantID = tenantID
		created.Status = "active"
		return created, nil
	}
	return nil, fmt.Errorf("could not allocate a unique SSO username")
}

// PurgeOldTelemetryForTenant deletes expired telemetry/progress/diagnostics
// rows only for host assets belonging to tenantID. Audit logs are append-only
// evidence and are never deleted.
func (p *Postgres) PurgeOldTelemetryForTenant(ctx context.Context, tenantID string, days int) (int64, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	var legalHold bool
	if err := p.pool.QueryRow(ctx, `SELECT COALESCE((SELECT legal_hold FROM tenant_settings WHERE tenant_id=$1), false)`, tenantID).Scan(&legalHold); err != nil {
		return 0, err
	}
	if legalHold {
		return 0, ErrTenantLegalHold
	}
	cutoff := time.Now().AddDate(0, 0, -days)
	var total int64
	// Delete expired terminal LLM analysis jobs before telemetry/finding cascade
	// removal; verdicts, provenance and suggestions cascade from the job.
	if tag, err := p.pool.Exec(ctx, `DELETE FROM llm_analysis_jobs j
USING crypto_findings cf, assets a
WHERE j.finding_id = cf.finding_id AND cf.host_uuid = a.host_uuid
  AND a.tenant_id = $2 AND j.created_at < $1
  AND j.status IN ('completed', 'failed', 'cancelled')`, cutoff, tenantID); err != nil {
		return 0, err
	} else {
		total += tag.RowsAffected()
	}
	// Historical scan runs (components and occurrence rows cascade).
	if tag, err := p.pool.Exec(ctx, `DELETE FROM scan_runs sr
USING assets a
WHERE sr.host_uuid = a.host_uuid AND a.tenant_id = $2 AND sr.scan_finished < $1`, cutoff, tenantID); err != nil {
		return 0, err
	} else {
		total += tag.RowsAffected()
	}
	tag, err := p.pool.Exec(ctx, `DELETE FROM telemetry_payloads
WHERE received_at < $1 AND host_uuid IN (SELECT host_uuid FROM assets WHERE tenant_id = $2)`, cutoff, tenantID)
	if err != nil {
		return 0, err
	}
	total += tag.RowsAffected()
	if tag, err := p.pool.Exec(ctx, `DELETE FROM agent_progress_events
WHERE recorded_at < $1 AND host_uuid IN (SELECT host_uuid FROM assets WHERE tenant_id = $2)`, cutoff, tenantID); err != nil {
		return 0, err
	} else {
		total += tag.RowsAffected()
	}
	if tag, err := p.pool.Exec(ctx, `DELETE FROM agent_diagnostics
WHERE updated_at < $1 AND host_uuid IN (SELECT host_uuid FROM assets WHERE tenant_id = $2)`, cutoff, tenantID); err != nil {
		return 0, err
	} else {
		total += tag.RowsAffected()
	}
	return total, nil
}

func (p *Postgres) PurgeOldTelemetry(ctx context.Context, days int) (int64, error) {
	return p.PurgeOldTelemetryForTenant(ctx, "default", days)
}

// RunRetentionPurge executes every tenant's retention policy that has auto_purge
// enabled. Idempotent across replicas (deletes are bounded by timestamp).
func (p *Postgres) RunRetentionPurge(ctx context.Context) (int64, error) {
	// Ensure the default policy row exists for deployments predating per-tenant policies.
	if _, err := p.GetRetentionPolicyForTenant(ctx, "default"); err != nil {
		return 0, err
	}
	rows, err := p.pool.Query(ctx, `SELECT p.tenant_id, p.retention_days
FROM fleet_retention_policies p
LEFT JOIN tenant_settings s ON s.tenant_id = p.tenant_id
WHERE p.auto_purge = 1 AND p.retention_days > 0 AND NOT COALESCE(s.legal_hold, false)`)
	if err != nil {
		return 0, err
	}
	type policyRow struct {
		tenant string
		days   int
	}
	var policies []policyRow
	for rows.Next() {
		var pr policyRow
		if err := rows.Scan(&pr.tenant, &pr.days); err != nil {
			rows.Close()
			return 0, err
		}
		policies = append(policies, pr)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	var total int64
	for _, pr := range policies {
		n, err := p.PurgeOldTelemetryForTenant(ctx, pr.tenant, pr.days)
		if err != nil {
			return total, err
		}
		total += n
	}
	return total, nil
}

type ConfigProfile struct {
	ProfileID    string    `json:"profile_id"`
	TenantID     string    `json:"tenant_id,omitempty"`
	Name         string    `json:"name"`
	ExcludeDirs  string    `json:"exclude_dirs"`
	MinKeySize   int       `json:"min_key_size"`
	ScanSchedule string    `json:"scan_schedule"`
	LLMApiKey    string    `json:"llm_api_key"`
	LLMApiUrl    string    `json:"llm_api_url"`
	UpdatedAt    time.Time `json:"updated_at"`
}

type AgentProfileMapping struct {
	HostUUID  string    `json:"host_uuid"`
	ProfileID string    `json:"profile_id"`
	MappedAt  time.Time `json:"mapped_at"`
}

func (p *Postgres) GetConfigProfiles(ctx context.Context) ([]ConfigProfile, error) {
	return p.GetConfigProfilesForTenant(ctx, "default")
}

func (p *Postgres) CreateConfigProfile(ctx context.Context, cp *ConfigProfile) error {
	return p.CreateConfigProfileForTenant(ctx, "default", cp)
}

func (p *Postgres) DeleteConfigProfile(ctx context.Context, profileID string) error {
	return p.DeleteConfigProfileForTenant(ctx, "default", profileID)
}

func (p *Postgres) GetAgentProfileMappings(ctx context.Context) ([]AgentProfileMapping, error) {
	return p.GetAgentProfileMappingsForTenant(ctx, "default")
}

func (p *Postgres) MapAgentToProfile(ctx context.Context, hostUUID, profileID string) error {
	return p.MapAgentToProfileForTenant(ctx, "default", hostUUID, profileID)
}

func (p *Postgres) GetConfigProfilesForTenant(ctx context.Context, tenantID string) ([]ConfigProfile, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	rows, err := p.pool.Query(ctx, `SELECT profile_id, COALESCE(tenant_id,'default'), name, exclude_dirs, min_key_size, scan_schedule, llm_api_key, llm_api_url, updated_at
FROM config_profiles WHERE tenant_id=$1 ORDER BY name ASC`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []ConfigProfile
	for rows.Next() {
		var cp ConfigProfile
		if err := rows.Scan(&cp.ProfileID, &cp.TenantID, &cp.Name, &cp.ExcludeDirs, &cp.MinKeySize, &cp.ScanSchedule, &cp.LLMApiKey, &cp.LLMApiUrl, &cp.UpdatedAt); err != nil {
			return nil, err
		}
		list = append(list, cp)
	}
	return list, rows.Err()
}

func (p *Postgres) CreateConfigProfileForTenant(ctx context.Context, tenantID string, cp *ConfigProfile) error {
	if tenantID == "" {
		tenantID = "default"
	}
	if cp.ProfileID == "" {
		cp.ProfileID = uuid.NewString()
	}
	cp.TenantID = tenantID
	tag, err := p.pool.Exec(ctx, `
INSERT INTO config_profiles (profile_id, tenant_id, name, exclude_dirs, min_key_size, scan_schedule, llm_api_key, llm_api_url, updated_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, now())
ON CONFLICT (profile_id) DO UPDATE SET
  name = EXCLUDED.name,
  exclude_dirs = EXCLUDED.exclude_dirs,
  min_key_size = EXCLUDED.min_key_size,
  scan_schedule = EXCLUDED.scan_schedule,
  llm_api_key = EXCLUDED.llm_api_key,
  llm_api_url = EXCLUDED.llm_api_url,
  updated_at = now()
WHERE config_profiles.tenant_id = EXCLUDED.tenant_id`,
		cp.ProfileID, tenantID, cp.Name, cp.ExcludeDirs, cp.MinKeySize, cp.ScanSchedule, cp.LLMApiKey, cp.LLMApiUrl)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return pgx.ErrNoRows
	}
	return nil
}

func (p *Postgres) DeleteConfigProfileForTenant(ctx context.Context, tenantID, profileID string) error {
	if tenantID == "" {
		tenantID = "default"
	}
	_, err := p.pool.Exec(ctx, `DELETE FROM config_profiles WHERE profile_id = $1 AND tenant_id = $2`, profileID, tenantID)
	return err
}

func (p *Postgres) GetAgentProfileMappingsForTenant(ctx context.Context, tenantID string) ([]AgentProfileMapping, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	rows, err := p.pool.Query(ctx, `SELECT m.host_uuid, m.profile_id, m.mapped_at
FROM agent_profile_mappings m JOIN assets a ON a.host_uuid = m.host_uuid
WHERE a.tenant_id = $1 ORDER BY m.mapped_at DESC`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []AgentProfileMapping
	for rows.Next() {
		var apm AgentProfileMapping
		if err := rows.Scan(&apm.HostUUID, &apm.ProfileID, &apm.MappedAt); err != nil {
			return nil, err
		}
		list = append(list, apm)
	}
	return list, rows.Err()
}

func (p *Postgres) MapAgentToProfileForTenant(ctx context.Context, tenantID, hostUUID, profileID string) error {
	if tenantID == "" {
		tenantID = "default"
	}
	if profileID == "" {
		_, err := p.pool.Exec(ctx, `DELETE FROM agent_profile_mappings m USING assets a
WHERE m.host_uuid = $1 AND a.host_uuid = m.host_uuid AND a.tenant_id = $2`, hostUUID, tenantID)
		return err
	}
	tag, err := p.pool.Exec(ctx, `
INSERT INTO agent_profile_mappings (host_uuid, profile_id, mapped_at)
SELECT $1, $2, now()
WHERE EXISTS (SELECT 1 FROM assets WHERE host_uuid = $1 AND tenant_id = $3)
  AND EXISTS (SELECT 1 FROM config_profiles WHERE profile_id = $2 AND tenant_id = $3)
ON CONFLICT (host_uuid) DO UPDATE SET
  profile_id = EXCLUDED.profile_id,
  mapped_at = now()`, hostUUID, profileID, tenantID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return pgx.ErrNoRows
	}
	return nil
}

type agentMatchContext struct {
	hostUUID        string
	osName          string
	businessService string
	criticality     string
	tags            []string
}

func containsStringFold(list []string, value string) bool {
	needle := strings.ToLower(strings.TrimSpace(value))
	if needle == "" {
		return false
	}
	for _, item := range list {
		if strings.ToLower(strings.TrimSpace(item)) == needle {
			return true
		}
	}
	return false
}

// agentGroupMatches reports whether an agent belongs to a group. Static host
// UUIDs and dynamic selectors are combined as a union; within dynamic
// selectors every non-empty criterion must match (AND).
func agentGroupMatches(g AgentGroup, ctx agentMatchContext) bool {
	for _, host := range g.StaticHostUUIDs {
		if host == ctx.hostUUID {
			return true
		}
	}
	hasDynamic := len(g.MatchTags) > 0 || len(g.MatchBusinessServices) > 0 || len(g.MatchCriticalities) > 0 || len(g.MatchOS) > 0
	if !hasDynamic {
		return false
	}
	if len(g.MatchTags) > 0 {
		matched := false
		for _, tag := range ctx.tags {
			if containsStringFold(g.MatchTags, tag) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if len(g.MatchBusinessServices) > 0 && !containsStringFold(g.MatchBusinessServices, ctx.businessService) {
		return false
	}
	if len(g.MatchCriticalities) > 0 && !containsStringFold(g.MatchCriticalities, ctx.criticality) {
		return false
	}
	if len(g.MatchOS) > 0 {
		osLower := strings.ToLower(strings.TrimSpace(ctx.osName))
		matched := false
		for _, want := range g.MatchOS {
			w := strings.ToLower(strings.TrimSpace(want))
			if w != "" && strings.Contains(osLower, w) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

// overlayFleetProfile applies non-empty/non-zero profile fields over fc so
// unset profile fields inherit lower-precedence configuration.
func overlayFleetProfile(fc *FleetConfig, cp ConfigProfile) {
	if cp.ExcludeDirs != "" {
		fc.ExcludeDirs = cp.ExcludeDirs
	}
	if cp.MinKeySize > 0 {
		fc.MinKeySize = cp.MinKeySize
	}
	if cp.ScanSchedule != "" {
		fc.ScanSchedule = cp.ScanSchedule
	}
	if cp.LLMApiKey != "" {
		fc.LLMApiKey = cp.LLMApiKey
	}
	if cp.LLMApiUrl != "" {
		fc.LLMApiUrl = cp.LLMApiUrl
	}
}

// GetConfigForAgent returns the effective fleet configuration for one agent by
// inheriting tenant fleet defaults, then applying matching enabled agent groups
// (lowest precedence first, so lower priority numbers win; applied_groups is
// reported highest precedence first), then the direct agent profile mapping.
func (p *Postgres) GetConfigForAgent(ctx context.Context, hostUUID string) (*FleetConfig, error) {
	tenantID := "default"
	osName := ""
	err := p.pool.QueryRow(ctx, `SELECT COALESCE(NULLIF(tenant_id,''),'default'), COALESCE(os_name,'') FROM assets WHERE host_uuid = $1`, hostUUID).Scan(&tenantID, &osName)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	fc, err := p.GetFleetConfigForTenant(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	meta, err := p.GetAssetMetadata(ctx, hostUUID)
	if err != nil {
		return nil, err
	}
	matchCtx := agentMatchContext{
		hostUUID: hostUUID, osName: osName,
		businessService: meta.BusinessService, criticality: meta.Criticality, tags: meta.Tags,
	}
	groups, err := p.ListAgentGroupsForTenant(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	profiles, err := p.GetConfigProfilesForTenant(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	profileByID := make(map[string]ConfigProfile, len(profiles))
	for _, cp := range profiles {
		profileByID[cp.ProfileID] = cp
	}
	matched := make([]AgentGroup, 0, len(groups))
	for _, g := range groups {
		if !g.Enabled || !agentGroupMatches(g, matchCtx) {
			continue
		}
		matched = append(matched, g)
	}
	// Groups are ordered highest precedence first (priority ASC, name ASC).
	for i := len(matched) - 1; i >= 0; i-- {
		g := matched[i]
		if g.ProfileID == "" {
			continue
		}
		if cp, ok := profileByID[g.ProfileID]; ok {
			overlayFleetProfile(fc, cp)
		}
	}
	if len(matched) > 0 {
		applied := make([]AppliedAgentGroup, len(matched))
		for i, g := range matched {
			applied[i] = AppliedAgentGroup{GroupID: g.GroupID, Name: g.Name, Priority: g.Priority}
		}
		fc.AppliedGroups = applied
	}
	var directProfileID string
	err = p.pool.QueryRow(ctx, `SELECT p.profile_id
FROM agent_profile_mappings m
JOIN config_profiles p ON m.profile_id = p.profile_id
WHERE m.host_uuid = $1 AND p.tenant_id = $2`, hostUUID, tenantID).Scan(&directProfileID)
	if err == nil {
		if cp, ok := profileByID[directProfileID]; ok {
			overlayFleetProfile(fc, cp)
		}
		fc.ProfileID = directProfileID
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	return fc, nil
}

const agentGroupColumns = `group_id, tenant_id, name, description, priority, enabled,
COALESCE(profile_id,''), match_tags, match_business_services, match_criticalities,
match_os, static_host_uuids, created_by, created_at, updated_at`

func scanAgentGroup(row pgx.Row) (*AgentGroup, error) {
	var g AgentGroup
	if err := row.Scan(&g.GroupID, &g.TenantID, &g.Name, &g.Description, &g.Priority, &g.Enabled,
		&g.ProfileID, &g.MatchTags, &g.MatchBusinessServices, &g.MatchCriticalities,
		&g.MatchOS, &g.StaticHostUUIDs, &g.CreatedBy, &g.CreatedAt, &g.UpdatedAt); err != nil {
		return nil, err
	}
	if g.MatchTags == nil {
		g.MatchTags = []string{}
	}
	if g.MatchBusinessServices == nil {
		g.MatchBusinessServices = []string{}
	}
	if g.MatchCriticalities == nil {
		g.MatchCriticalities = []string{}
	}
	if g.MatchOS == nil {
		g.MatchOS = []string{}
	}
	if g.StaticHostUUIDs == nil {
		g.StaticHostUUIDs = []string{}
	}
	return &g, nil
}

func (p *Postgres) ListAgentGroupsForTenant(ctx context.Context, tenantID string) ([]AgentGroup, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	rows, err := p.pool.Query(ctx, `SELECT `+agentGroupColumns+`
FROM agent_groups WHERE tenant_id=$1 ORDER BY priority ASC, name ASC`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AgentGroup{}
	for rows.Next() {
		g, err := scanAgentGroup(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *g)
	}
	return out, rows.Err()
}

func (p *Postgres) GetAgentGroupForTenant(ctx context.Context, tenantID, groupID string) (*AgentGroup, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	row := p.pool.QueryRow(ctx, `SELECT `+agentGroupColumns+`
FROM agent_groups WHERE tenant_id=$1 AND group_id=$2`, tenantID, groupID)
	return scanAgentGroup(row)
}

func (p *Postgres) CreateAgentGroupForTenant(ctx context.Context, tenantID string, g *AgentGroup) error {
	if tenantID == "" {
		tenantID = "default"
	}
	if g.GroupID == "" {
		g.GroupID = uuid.NewString()
	}
	ensure := func(items []string) []string {
		if items == nil {
			return []string{}
		}
		return items
	}
	g.TenantID = tenantID
	g.MatchTags = ensure(g.MatchTags)
	g.MatchBusinessServices = ensure(g.MatchBusinessServices)
	g.MatchCriticalities = ensure(g.MatchCriticalities)
	g.MatchOS = ensure(g.MatchOS)
	g.StaticHostUUIDs = ensure(g.StaticHostUUIDs)
	row := p.pool.QueryRow(ctx, `
INSERT INTO agent_groups (group_id, tenant_id, name, description, priority, enabled, profile_id,
  match_tags, match_business_services, match_criticalities, match_os, static_host_uuids, created_by)
SELECT $1,$2,$3,$4,$5,$6,NULLIF($7,''),$8,$9,$10,$11,$12,$13
WHERE $7 = '' OR EXISTS (SELECT 1 FROM config_profiles WHERE profile_id=$7 AND tenant_id=$2)
ON CONFLICT (group_id) DO UPDATE SET
  name=EXCLUDED.name,
  description=EXCLUDED.description,
  priority=EXCLUDED.priority,
  enabled=EXCLUDED.enabled,
  profile_id=EXCLUDED.profile_id,
  match_tags=EXCLUDED.match_tags,
  match_business_services=EXCLUDED.match_business_services,
  match_criticalities=EXCLUDED.match_criticalities,
  match_os=EXCLUDED.match_os,
  static_host_uuids=EXCLUDED.static_host_uuids,
  updated_at=now()
WHERE agent_groups.tenant_id = EXCLUDED.tenant_id
RETURNING created_by, created_at, updated_at`,
		g.GroupID, tenantID, g.Name, g.Description, g.Priority, g.Enabled, g.ProfileID,
		g.MatchTags, g.MatchBusinessServices, g.MatchCriticalities, g.MatchOS, g.StaticHostUUIDs, g.CreatedBy)
	if err := row.Scan(&g.CreatedBy, &g.CreatedAt, &g.UpdatedAt); err != nil {
		return err
	}
	return nil
}

func (p *Postgres) DeleteAgentGroupForTenant(ctx context.Context, tenantID, groupID string) (bool, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	tag, err := p.pool.Exec(ctx, `DELETE FROM agent_groups WHERE tenant_id=$1 AND group_id=$2`, tenantID, groupID)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

func (p *Postgres) ListAgentGroupMembersForTenant(ctx context.Context, tenantID, groupID string) ([]AgentGroupMember, error) {
	group, err := p.GetAgentGroupForTenant(ctx, tenantID, groupID)
	if err != nil {
		return nil, err
	}
	if tenantID == "" {
		tenantID = "default"
	}
	rows, err := p.pool.Query(ctx, `
SELECT a.host_uuid, COALESCE(a.hostname,''), COALESCE(a.os_name,''),
       COALESCE(m.business_service,''), COALESCE(m.criticality,'medium'), COALESCE(m.tags,'{}')
FROM assets a
LEFT JOIN asset_metadata m ON m.host_uuid = a.host_uuid
WHERE a.tenant_id = $1 AND COALESCE(m.lifecycle_status,'active') <> 'decommissioned'
ORDER BY a.hostname, a.host_uuid`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AgentGroupMember{}
	for rows.Next() {
		var member AgentGroupMember
		if err := rows.Scan(&member.HostUUID, &member.Hostname, &member.OSName,
			&member.BusinessService, &member.Criticality, &member.Tags); err != nil {
			return nil, err
		}
		if member.Tags == nil {
			member.Tags = []string{}
		}
		ctxMatch := agentMatchContext{
			hostUUID: member.HostUUID, osName: member.OSName,
			businessService: member.BusinessService, criticality: member.Criticality, tags: member.Tags,
		}
		if agentGroupMatches(*group, ctxMatch) {
			out = append(out, member)
		}
	}
	return out, rows.Err()
}

// AgentGroupIDsForHost returns enabled tenant agent groups whose static or
// dynamic selectors currently match hostUUID.
func (p *Postgres) AgentGroupIDsForHost(ctx context.Context, tenantID, hostUUID string) ([]string, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	var osName string
	err := p.pool.QueryRow(ctx, `SELECT COALESCE(os_name,'') FROM assets WHERE host_uuid=$1 AND tenant_id=$2`, hostUUID, tenantID).Scan(&osName)
	if errors.Is(err, pgx.ErrNoRows) {
		return []string{}, nil
	}
	if err != nil {
		return nil, err
	}
	meta, err := p.GetAssetMetadata(ctx, hostUUID)
	if err != nil {
		return nil, err
	}
	matchCtx := agentMatchContext{
		hostUUID: hostUUID, osName: osName,
		businessService: meta.BusinessService, criticality: meta.Criticality, tags: meta.Tags,
	}
	groups, err := p.ListAgentGroupsForTenant(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	out := []string{}
	for _, g := range groups {
		if g.Enabled && agentGroupMatches(g, matchCtx) {
			out = append(out, g.GroupID)
		}
	}
	return out, nil
}

const agentBulkOperationColumns = `operation_id::text, tenant_id, group_id, group_name, action, profile_id, status, actor,
created_at, updated_at, completed_at, rolled_back_at, rollback_by`

type agentBulkRowScanner interface {
	Scan(dest ...any) error
}

func scanAgentBulkOperation(row agentBulkRowScanner) (*AgentBulkOperation, error) {
	var op AgentBulkOperation
	if err := row.Scan(&op.OperationID, &op.TenantID, &op.GroupID, &op.GroupName, &op.Action, &op.ProfileID,
		&op.Status, &op.Actor, &op.CreatedAt, &op.UpdatedAt, &op.CompletedAt, &op.RolledBackAt, &op.RollbackBy); err != nil {
		return nil, err
	}
	return &op, nil
}

// CreateAgentBulkOperation persists an operation and its per-agent items in
// one transaction. Scan actions enqueue durable janus-agent control commands;
// assign-profile updates direct profile mappings while recording the prior
// mapping for later rollback.
func (p *Postgres) CreateAgentBulkOperation(ctx context.Context, tenantID string, op *AgentBulkOperation) error {
	if tenantID == "" {
		tenantID = "default"
	}
	if len(op.Items) == 0 {
		return errors.New("bulk operation has no items")
	}
	if op.OperationID == "" {
		op.OperationID = uuid.NewString()
	}
	now := time.Now().UTC()
	initialStatus := "queued"
	assignProfile := op.Action == "assign-profile"
	if assignProfile {
		initialStatus = "completed"
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `INSERT INTO agent_bulk_operations
(operation_id, tenant_id, group_id, group_name, action, profile_id, status, actor, created_at, updated_at)
VALUES ($1::uuid,$2,$3,$4,$5,$6,$7,$8,$9,$9)`,
		op.OperationID, tenantID, op.GroupID, op.GroupName, op.Action, op.ProfileID, initialStatus, op.Actor, now); err != nil {
		return err
	}
	for i := range op.Items {
		item := &op.Items[i]
		item.OperationID = op.OperationID
		item.Error = ""
		if assignProfile {
			var prev string
			err := tx.QueryRow(ctx, `SELECT m.profile_id
FROM agent_profile_mappings m
JOIN assets a ON a.host_uuid = m.host_uuid
JOIN config_profiles p ON p.profile_id = m.profile_id
WHERE m.host_uuid=$1 AND a.tenant_id=$2 AND p.tenant_id=$2`, item.HostUUID, tenantID).Scan(&prev)
			if err == nil {
				item.PreviousProfileID = prev
				item.PreviousProfileSet = true
			} else if !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
			tag, err := tx.Exec(ctx, `INSERT INTO agent_profile_mappings (host_uuid, profile_id, mapped_at)
SELECT $1,$2,$3
WHERE EXISTS (SELECT 1 FROM assets WHERE host_uuid=$1 AND tenant_id=$4)
  AND EXISTS (SELECT 1 FROM config_profiles WHERE profile_id=$2 AND tenant_id=$4)
ON CONFLICT (host_uuid) DO UPDATE SET profile_id=EXCLUDED.profile_id, mapped_at=EXCLUDED.mapped_at`,
				item.HostUUID, op.ProfileID, now, tenantID)
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 0 {
				return pgx.ErrNoRows
			}
			item.ResultProfileID = op.ProfileID
			item.Status = "completed"
			item.CommandID = ""
		} else {
			if item.CommandID == "" {
				item.CommandID = uuid.NewString()
			}
			cmd := &pb.MigrationCommand{
				CommandId:        item.CommandID,
				HostUuid:         item.HostUUID,
				TargetService:    "janus-agent",
				MigrationProfile: op.Action,
				DryRun:           false,
			}
			raw, jerr := json.Marshal(cmd)
			if jerr != nil {
				return jerr
			}
			if _, err := tx.Exec(ctx, `INSERT INTO agent_commands (command_id, host_uuid, command_payload, status)
VALUES ($1,$2,$3::jsonb,'queued') ON CONFLICT (command_id) DO NOTHING`, item.CommandID, item.HostUUID, string(raw)); err != nil {
				return err
			}
			item.Status = "queued"
		}
		if err := tx.QueryRow(ctx, `INSERT INTO agent_bulk_operation_items
(operation_id, tenant_id, host_uuid, hostname, command_id, previous_profile_id, previous_profile_set,
 result_profile_id, status, error, created_at, updated_at)
VALUES ($1::uuid,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$11) RETURNING item_id`,
			op.OperationID, tenantID, item.HostUUID, item.Hostname, item.CommandID,
			item.PreviousProfileID, item.PreviousProfileSet, item.ResultProfileID,
			item.Status, item.Error, now).Scan(&item.ItemID); err != nil {
			return err
		}
		item.UpdatedAt = now
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	op.TenantID = tenantID
	op.Status = initialStatus
	op.CreatedAt = now
	op.UpdatedAt = now
	if assignProfile {
		op.CompletedAt = &now
	}
	return nil
}

func (p *Postgres) hydrateAgentBulkOperation(ctx context.Context, tenantID string, op *AgentBulkOperation, includeItems bool) error {
	rows, err := p.pool.Query(ctx, `SELECT i.item_id, i.host_uuid, i.hostname, i.command_id, i.status, i.error,
  i.previous_profile_id, i.previous_profile_set, i.result_profile_id, i.updated_at,
  COALESCE(c.status,''), COALESCE(c.output,'')
FROM agent_bulk_operation_items i
LEFT JOIN agent_commands c ON c.command_id = i.command_id AND i.command_id <> ''
WHERE i.operation_id::text=$1 AND i.tenant_id=$2
ORDER BY i.item_id`, op.OperationID, tenantID)
	if err != nil {
		return err
	}
	defer rows.Close()
	items := []AgentBulkOperationItem{}
	for rows.Next() {
		var item AgentBulkOperationItem
		var cmdStatus, cmdOutput string
		if err := rows.Scan(&item.ItemID, &item.HostUUID, &item.Hostname, &item.CommandID, &item.Status, &item.Error,
			&item.PreviousProfileID, &item.PreviousProfileSet, &item.ResultProfileID, &item.UpdatedAt,
			&cmdStatus, &cmdOutput); err != nil {
			return err
		}
		item.OperationID = op.OperationID
		if item.CommandID != "" && item.Status == "queued" {
			switch cmdStatus {
			case "delivered":
				item.Status = "delivered"
			case "executing":
				item.Status = "executing"
			case "completed":
				item.Status = "completed"
			case "failed":
				item.Status = "failed"
				item.Error = cmdOutput
			}
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	total := len(items)
	completed, failed, pending, rolledBack := 0, 0, 0, 0
	anyStarted := false
	for _, item := range items {
		switch item.Status {
		case "completed":
			completed++
			anyStarted = true
		case "failed", "rollback_failed":
			failed++
			anyStarted = true
		case "rolled_back":
			rolledBack++
			anyStarted = true
		case "queued", "":
			pending++
		default:
			pending++
			anyStarted = true
		}
	}
	op.TotalItems = total
	op.CompletedItems = completed
	op.FailedItems = failed
	op.PendingItems = pending
	op.RolledBackItems = rolledBack
	switch {
	case op.RolledBackAt != nil:
		if failed > 0 {
			op.Status = "rollback_partial"
		} else {
			op.Status = "rolled_back"
		}
	case total > 0 && completed == total:
		op.Status = "completed"
	case total > 0 && failed == total:
		op.Status = "failed"
	case total > 0 && pending == 0:
		op.Status = "partially_completed"
	case anyStarted || completed > 0 || failed > 0:
		op.Status = "in_progress"
	default:
		op.Status = "queued"
	}
	if (op.Status == "completed" || op.Status == "partially_completed" || op.Status == "failed") && op.CompletedAt == nil {
		t := op.UpdatedAt
		op.CompletedAt = &t
	}
	if includeItems {
		op.Items = items
	} else {
		op.Items = nil
	}
	return nil
}

func (p *Postgres) GetAgentBulkOperation(ctx context.Context, tenantID, operationID string) (*AgentBulkOperation, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	row := p.pool.QueryRow(ctx, `SELECT `+agentBulkOperationColumns+`
FROM agent_bulk_operations WHERE tenant_id=$1 AND operation_id::text=$2`, tenantID, operationID)
	op, err := scanAgentBulkOperation(row)
	if err != nil {
		return nil, err
	}
	if err := p.hydrateAgentBulkOperation(ctx, tenantID, op, true); err != nil {
		return nil, err
	}
	return op, nil
}

func (p *Postgres) ListAgentBulkOperations(ctx context.Context, tenantID string, limit int) ([]AgentBulkOperation, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := p.pool.Query(ctx, `SELECT `+agentBulkOperationColumns+`
FROM agent_bulk_operations WHERE tenant_id=$1 ORDER BY created_at DESC, operation_id DESC LIMIT $2`, tenantID, limit)
	if err != nil {
		return nil, err
	}
	ops := []AgentBulkOperation{}
	for rows.Next() {
		op, err := scanAgentBulkOperation(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		ops = append(ops, *op)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	for i := range ops {
		if err := p.hydrateAgentBulkOperation(ctx, tenantID, &ops[i], false); err != nil {
			return nil, err
		}
	}
	return ops, nil
}

// RollbackAgentBulkOperation restores the direct profile mappings captured by
// an assign-profile operation. If a mapping was changed after the operation or
// a previous profile/asset was deleted, that item is marked rollback_failed
// while other items are still restored.
func (p *Postgres) RollbackAgentBulkOperation(ctx context.Context, tenantID, operationID, actor string, now time.Time) (*AgentBulkOperation, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	op, err := p.GetAgentBulkOperation(ctx, tenantID, operationID)
	if err != nil {
		return nil, err
	}
	if op.Action != "assign-profile" {
		return nil, ErrBulkOperationNotRollbackable
	}
	if op.RolledBackAt != nil {
		return nil, ErrBulkOperationAlreadyRolledBack
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for i := range op.Items {
		item := &op.Items[i]
		status := "rolled_back"
		errMsg := ""
		var current string
		curErr := tx.QueryRow(ctx, `SELECT m.profile_id
FROM agent_profile_mappings m JOIN assets a ON a.host_uuid = m.host_uuid
WHERE m.host_uuid=$1 AND a.tenant_id=$2`, item.HostUUID, tenantID).Scan(&current)
		if curErr != nil && !errors.Is(curErr, pgx.ErrNoRows) {
			return nil, curErr
		}
		if curErr == nil && current != op.ProfileID {
			status = "rollback_failed"
			errMsg = "profile mapping changed since operation"
		} else if item.PreviousProfileSet {
			var assetOK, profileOK bool
			if err := tx.QueryRow(ctx, `SELECT
EXISTS (SELECT 1 FROM assets WHERE host_uuid=$1 AND tenant_id=$3),
EXISTS (SELECT 1 FROM config_profiles WHERE profile_id=$2 AND tenant_id=$3)`,
				item.HostUUID, item.PreviousProfileID, tenantID).Scan(&assetOK, &profileOK); err != nil {
				return nil, err
			}
			if !assetOK || !profileOK {
				status = "rollback_failed"
				errMsg = "previous profile or asset no longer exists in tenant"
			} else if _, err := tx.Exec(ctx, `INSERT INTO agent_profile_mappings (host_uuid, profile_id, mapped_at)
VALUES ($1,$2,$3)
ON CONFLICT (host_uuid) DO UPDATE SET profile_id=EXCLUDED.profile_id, mapped_at=EXCLUDED.mapped_at`,
				item.HostUUID, item.PreviousProfileID, now); err != nil {
				return nil, err
			}
		} else {
			if _, err := tx.Exec(ctx, `DELETE FROM agent_profile_mappings
WHERE host_uuid=$1 AND host_uuid IN (SELECT host_uuid FROM assets WHERE tenant_id=$2)`, item.HostUUID, tenantID); err != nil {
				return nil, err
			}
		}
		if _, err := tx.Exec(ctx, `UPDATE agent_bulk_operation_items
SET status=$3, error=$4, updated_at=$5
WHERE operation_id::text=$1 AND tenant_id=$2 AND host_uuid=$6`,
			operationID, tenantID, status, errMsg, now, item.HostUUID); err != nil {
			return nil, err
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE agent_bulk_operations
SET rolled_back_at=$3, rollback_by=$4, updated_at=$3
WHERE operation_id::text=$1 AND tenant_id=$2`, operationID, tenantID, now, actor); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return p.GetAgentBulkOperation(ctx, tenantID, operationID)
}

// QuarantineAgent marks a tenant agent as quarantined; while active, durable
// agent commands and signed migration commands are not delivered to the host.
func (p *Postgres) QuarantineAgent(ctx context.Context, tenantID, hostUUID, reason, actor string, now time.Time) error {
	if tenantID == "" {
		tenantID = "default"
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	tag, err := p.pool.Exec(ctx, `INSERT INTO agent_quarantines
(host_uuid, tenant_id, reason, quarantined_by, quarantined_at, released_by, released_at)
SELECT $1,$2,$3,$4,$5,'',NULL
WHERE EXISTS (SELECT 1 FROM assets WHERE host_uuid=$1 AND tenant_id=$2)
ON CONFLICT (host_uuid) DO UPDATE SET
  tenant_id=EXCLUDED.tenant_id,
  reason=EXCLUDED.reason,
  quarantined_by=EXCLUDED.quarantined_by,
  quarantined_at=EXCLUDED.quarantined_at,
  released_by='',
  released_at=NULL`, hostUUID, tenantID, reason, actor, now)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return pgx.ErrNoRows
	}
	return nil
}

// ActiveAgentQuarantine returns whether the host currently has an active
// (unreleased) quarantine and its reason. Missing rows mean not quarantined.
func (p *Postgres) ActiveAgentQuarantine(ctx context.Context, hostUUID string) (bool, string, error) {
	hostUUID = strings.TrimSpace(hostUUID)
	if hostUUID == "" {
		return false, "", nil
	}
	var reason string
	err := p.pool.QueryRow(ctx, `SELECT reason FROM agent_quarantines
WHERE host_uuid=$1 AND released_at IS NULL`, hostUUID).Scan(&reason)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, "", nil
	}
	if err != nil {
		return false, "", err
	}
	return true, reason, nil
}

// ReleaseAgentQuarantine lifts an active quarantine for a tenant agent.
func (p *Postgres) ReleaseAgentQuarantine(ctx context.Context, tenantID, hostUUID, actor string, now time.Time) (bool, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	tag, err := p.pool.Exec(ctx, `UPDATE agent_quarantines
SET released_by=$3, released_at=$4
WHERE tenant_id=$2 AND host_uuid=$1 AND released_at IS NULL`, hostUUID, tenantID, actor, now)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

// ListAgentHealthForTenant returns managed-agent health snapshots including
// staleness, active quarantine state and janus-agent command counts since the
// supplied cutoff.
func (p *Postgres) ListAgentHealthForTenant(ctx context.Context, tenantID string, since time.Time) ([]AgentHealthSnapshot, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	if since.IsZero() {
		since = time.Now().UTC().Add(-24 * time.Hour)
	}
	rows, err := p.pool.Query(ctx, fmt.Sprintf(`
SELECT a.host_uuid, COALESCE(a.hostname,''), COALESCE(a.os_name,''), COALESCE(a.agent_version,''),
  COALESCE(a.status,''), COALESCE(m.lifecycle_status,'active'), a.last_seen,
  (a.last_seen < now() - interval '%d seconds'),
  (q.host_uuid IS NOT NULL), COALESCE(q.reason,''), COALESCE(q.quarantined_by,''), q.quarantined_at,
  COALESCE(c.total,0), COALESCE(c.failed,0)
FROM assets a
LEFT JOIN asset_metadata m ON m.host_uuid = a.host_uuid
LEFT JOIN agent_quarantines q ON q.host_uuid = a.host_uuid AND q.released_at IS NULL
LEFT JOIN LATERAL (
  SELECT count(*) AS total, count(*) FILTER (WHERE ac.status='failed') AS failed
  FROM agent_commands ac
  WHERE ac.host_uuid = a.host_uuid
    AND ac.command_payload->>'target_service' = 'janus-agent'
    AND ac.queued_at >= $2
) c ON true
WHERE a.tenant_id=$1 AND a.managed_agent
ORDER BY a.hostname, a.host_uuid`, p.stallSeconds), tenantID, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AgentHealthSnapshot{}
	for rows.Next() {
		var s AgentHealthSnapshot
		var total, failed int64
		if err := rows.Scan(&s.HostUUID, &s.Hostname, &s.OSName, &s.AgentVersion,
			&s.Status, &s.LifecycleStatus, &s.LastSeen, &s.Stalled,
			&s.Quarantined, &s.QuarantineReason, &s.QuarantinedBy, &s.QuarantinedAt,
			&total, &failed); err != nil {
			return nil, err
		}
		s.CommandTotal = int(total)
		s.CommandFailed = int(failed)
		out = append(out, s)
	}
	return out, rows.Err()
}

const pluginRegistryColumns = `plugin_id, tenant_id, name, version, description, command, args,
timeout_seconds, max_memory_mb, max_cpu_percent, enabled, created_by, created_at, updated_at,
COALESCE((SELECT count(DISTINCT sc.host_uuid) FROM scan_components sc
  JOIN assets a ON a.host_uuid = sc.host_uuid
  WHERE a.tenant_id = plugin_registry.tenant_id
    AND sc.component_type = 'agent-plugin-output'
    AND sc.name = plugin_registry.name), 0),
(SELECT max(sc.scan_finished) FROM scan_components sc
  JOIN assets a ON a.host_uuid = sc.host_uuid
  WHERE a.tenant_id = plugin_registry.tenant_id
    AND sc.component_type = 'agent-plugin-output'
    AND sc.name = plugin_registry.name)`

func scanPluginRegistryEntry(row agentBulkRowScanner) (*PluginRegistryEntry, error) {
	var e PluginRegistryEntry
	var reporting int64
	if err := row.Scan(&e.PluginID, &e.TenantID, &e.Name, &e.Version, &e.Description, &e.Command, &e.Args,
		&e.TimeoutSeconds, &e.MaxMemoryMB, &e.MaxCPUPercent, &e.Enabled, &e.CreatedBy, &e.CreatedAt, &e.UpdatedAt,
		&reporting, &e.LastReportedAt); err != nil {
		return nil, err
	}
	e.AgentsReporting = int(reporting)
	if e.Args == nil {
		e.Args = []string{}
	}
	return &e, nil
}

func (p *Postgres) ListPluginRegistryForTenant(ctx context.Context, tenantID string) ([]PluginRegistryEntry, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	rows, err := p.pool.Query(ctx, `SELECT `+pluginRegistryColumns+`
FROM plugin_registry WHERE tenant_id=$1 ORDER BY name ASC, version DESC`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PluginRegistryEntry{}
	for rows.Next() {
		e, err := scanPluginRegistryEntry(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *e)
	}
	return out, rows.Err()
}

func (p *Postgres) GetPluginRegistryEntryForTenant(ctx context.Context, tenantID, pluginID string) (*PluginRegistryEntry, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	row := p.pool.QueryRow(ctx, `SELECT `+pluginRegistryColumns+`
FROM plugin_registry WHERE tenant_id=$1 AND plugin_id=$2`, tenantID, pluginID)
	return scanPluginRegistryEntry(row)
}

func (p *Postgres) UpsertPluginRegistryEntryForTenant(ctx context.Context, tenantID string, e *PluginRegistryEntry) error {
	if tenantID == "" {
		tenantID = "default"
	}
	if e.PluginID == "" {
		e.PluginID = uuid.NewString()
	}
	if e.Args == nil {
		e.Args = []string{}
	}
	row := p.pool.QueryRow(ctx, `INSERT INTO plugin_registry
(plugin_id, tenant_id, name, version, description, command, args, timeout_seconds, max_memory_mb, max_cpu_percent, enabled, created_by)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
ON CONFLICT (plugin_id) DO UPDATE SET
  name=EXCLUDED.name,
  version=EXCLUDED.version,
  description=EXCLUDED.description,
  command=EXCLUDED.command,
  args=EXCLUDED.args,
  timeout_seconds=EXCLUDED.timeout_seconds,
  max_memory_mb=EXCLUDED.max_memory_mb,
  max_cpu_percent=EXCLUDED.max_cpu_percent,
  enabled=EXCLUDED.enabled,
  updated_at=now()
WHERE plugin_registry.tenant_id = EXCLUDED.tenant_id
RETURNING tenant_id, created_by, created_at, updated_at`,
		e.PluginID, tenantID, e.Name, e.Version, e.Description, e.Command, e.Args,
		e.TimeoutSeconds, e.MaxMemoryMB, e.MaxCPUPercent, e.Enabled, e.CreatedBy)
	return row.Scan(&e.TenantID, &e.CreatedBy, &e.CreatedAt, &e.UpdatedAt)
}

func (p *Postgres) DeletePluginRegistryEntryForTenant(ctx context.Context, tenantID, pluginID string) (bool, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	tag, err := p.pool.Exec(ctx, `DELETE FROM plugin_registry WHERE tenant_id=$1 AND plugin_id=$2`, tenantID, pluginID)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

// ---------------------------------------------------------------------------
// LLM Analysis Jobs
// ---------------------------------------------------------------------------

func (p *Postgres) CreateAnalysisJob(ctx context.Context, job *LLMAnalysisJob) error {
	if job.JobID == "" {
		job.JobID = uuid.NewString()
	}
	_, err := p.pool.Exec(ctx, `
INSERT INTO llm_analysis_jobs (job_id, finding_id, job_type, status, error_msg, created_by, created_at)
VALUES ($1, $2, $3, $4, $5, $6, now())
ON CONFLICT (job_id) DO NOTHING`,
		job.JobID, job.FindingID, job.JobType, job.Status, job.ErrorMsg, job.CreatedBy)
	return err
}

func (p *Postgres) GetAnalysisJob(ctx context.Context, jobID string) (*LLMAnalysisJob, error) {
	var j LLMAnalysisJob
	err := p.pool.QueryRow(ctx, `
SELECT job_id, finding_id, job_type, status, error_msg, created_by, created_at, started_at, completed_at
FROM llm_analysis_jobs WHERE job_id = $1`, jobID).Scan(
		&j.JobID, &j.FindingID, &j.JobType, &j.Status, &j.ErrorMsg, &j.CreatedBy,
		&j.CreatedAt, &j.StartedAt, &j.CompletedAt)
	if err != nil {
		return nil, err
	}
	return &j, nil
}

func (p *Postgres) UpdateAnalysisJob(ctx context.Context, job *LLMAnalysisJob) error {
	_, err := p.pool.Exec(ctx, `
UPDATE llm_analysis_jobs SET status=$2, error_msg=$3, started_at=$4, completed_at=$5 WHERE job_id=$1`,
		job.JobID, job.Status, job.ErrorMsg, job.StartedAt, job.CompletedAt)
	return err
}

func (p *Postgres) ListAnalysisJobs(ctx context.Context, params QueryParams) ([]LLMAnalysisJob, int64, error) {
	if params.Limit <= 0 || params.Limit > 200 {
		params.Limit = 50
	}
	args := []any{}
	where := " WHERE 1=1"
	if params.Search != "" {
		args = append(args, params.Search)
		where += " AND (finding_id=$" + fmt.Sprint(len(args)) + " OR status=$" + fmt.Sprint(len(args)) + ")"
	}
	if params.HostUUID != "" {
		args = append(args, params.HostUUID)
		where += " AND finding_id IN (SELECT finding_id FROM crypto_findings WHERE host_uuid=$" + fmt.Sprint(len(args)) + ")"
	}
	if params.TenantID != "" {
		args = append(args, params.TenantID)
		where += " AND finding_id IN (SELECT f.finding_id FROM crypto_findings f JOIN assets a ON a.host_uuid = f.host_uuid WHERE a.tenant_id=$" + fmt.Sprint(len(args)) + ")"
	}
	countArgs := append([]any(nil), args...)
	args = append(args, params.Limit, max(params.Offset, 0))
	lp, op := "$"+fmt.Sprint(len(args)-1), "$"+fmt.Sprint(len(args))
	rows, err := p.pool.Query(ctx, `SELECT job_id, finding_id, job_type, status, error_msg, created_by, created_at, started_at, completed_at
FROM llm_analysis_jobs`+where+` ORDER BY created_at DESC LIMIT `+lp+` OFFSET `+op, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var jobs []LLMAnalysisJob
	for rows.Next() {
		var j LLMAnalysisJob
		if err := rows.Scan(&j.JobID, &j.FindingID, &j.JobType, &j.Status, &j.ErrorMsg, &j.CreatedBy,
			&j.CreatedAt, &j.StartedAt, &j.CompletedAt); err != nil {
			return nil, 0, err
		}
		jobs = append(jobs, j)
	}
	var total int64
	_ = p.pool.QueryRow(ctx, "SELECT count(*) FROM llm_analysis_jobs"+where, countArgs...).Scan(&total)
	return jobs, total, rows.Err()
}

// ---------------------------------------------------------------------------
// LLM Verdicts
// ---------------------------------------------------------------------------

func (p *Postgres) CreateVerdict(ctx context.Context, v *LLMVerdict) error {
	if v.VerdictID == "" {
		v.VerdictID = uuid.NewString()
	}
	cites, _ := json.Marshal(v.EvidenceCitations)
	_, err := p.pool.Exec(ctx, `
INSERT INTO llm_verdicts (verdict_id, job_id, finding_id, verdict, adjusted_severity, confidence, reasoning,
  evidence_citations, abstention_reason, model, prompt_version, created_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9,$10,$11,now())
ON CONFLICT (verdict_id) DO NOTHING`,
		v.VerdictID, v.JobID, v.FindingID, v.Verdict, v.AdjustedSeverity, v.Confidence,
		v.Reasoning, string(cites), v.AbstentionReason, v.Model, v.PromptVersion)
	return err
}

// ErrVerdictNotFound is returned by SetVerdictReview when no verdict matches the id.
var ErrVerdictNotFound = errors.New("verdict not found")

const verdictColumns = `verdict_id, job_id, finding_id, verdict, adjusted_severity, confidence, reasoning,
  evidence_citations, abstention_reason, model, prompt_version, created_at,
  review_decision, reviewed_by, reviewed_at, review_note`

func scanVerdict(row interface{ Scan(...any) error }) (*LLMVerdict, error) {
	var v LLMVerdict
	var cites []byte
	var reviewedAt *time.Time
	err := row.Scan(
		&v.VerdictID, &v.JobID, &v.FindingID, &v.Verdict, &v.AdjustedSeverity, &v.Confidence,
		&v.Reasoning, &cites, &v.AbstentionReason, &v.Model, &v.PromptVersion, &v.CreatedAt,
		&v.ReviewDecision, &v.ReviewedBy, &reviewedAt, &v.ReviewNote)
	if err != nil {
		return nil, err
	}
	v.ReviewedAt = reviewedAt
	_ = json.Unmarshal(cites, &v.EvidenceCitations)
	return &v, nil
}

func (p *Postgres) GetVerdictByFinding(ctx context.Context, findingID string) (*LLMVerdict, error) {
	return scanVerdict(p.pool.QueryRow(ctx,
		`SELECT `+verdictColumns+` FROM llm_verdicts WHERE finding_id=$1 ORDER BY created_at DESC LIMIT 1`, findingID))
}

func (p *Postgres) GetVerdictByID(ctx context.Context, verdictID string) (*LLMVerdict, error) {
	return scanVerdict(p.pool.QueryRow(ctx,
		`SELECT `+verdictColumns+` FROM llm_verdicts WHERE verdict_id=$1`, verdictID))
}

func (p *Postgres) GetVerdictByJob(ctx context.Context, jobID string) (*LLMVerdict, error) {
	return scanVerdict(p.pool.QueryRow(ctx,
		`SELECT `+verdictColumns+` FROM llm_verdicts WHERE job_id=$1`, jobID))
}

// SetVerdictReview records a human approve/reject decision on an LLM verdict (LLM-022)
// and returns the updated row. It does not change finding state — the decision is an
// audit record; applying it stays an explicit operator action (authority inversion).
// Returns pgx.ErrNoRows if the verdict_id does not exist.
func (p *Postgres) SetVerdictReview(ctx context.Context, verdictID, decision, reviewedBy, note string) (*LLMVerdict, error) {
	v, err := scanVerdict(p.pool.QueryRow(ctx, `
UPDATE llm_verdicts
SET review_decision=$2, reviewed_by=$3, review_note=$4, reviewed_at=now()
WHERE verdict_id=$1
RETURNING `+verdictColumns, verdictID, decision, reviewedBy, note))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrVerdictNotFound
	}
	return v, err
}

// ---------------------------------------------------------------------------
// LLM Provenance
// ---------------------------------------------------------------------------

func (p *Postgres) RecordProvenance(ctx context.Context, prov *LLMProvenance) error {
	if prov.ProvenanceID == "" {
		prov.ProvenanceID = uuid.NewString()
	}
	_, err := p.pool.Exec(ctx, `
INSERT INTO llm_provenance (provenance_id, job_id, finding_id, provider, model, prompt_name, prompt_version,
  input_hash, output_hash, tokens_in, tokens_out, latency_ms, created_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,now())`,
		prov.ProvenanceID, prov.JobID, prov.FindingID, prov.Provider, prov.Model,
		prov.PromptName, prov.PromptVersion, prov.InputHash, prov.OutputHash,
		prov.TokensIn, prov.TokensOut, prov.LatencyMS)
	return err
}

func (p *Postgres) ListProvenance(ctx context.Context, findingID string) ([]LLMProvenance, error) {
	rows, err := p.pool.Query(ctx, `
SELECT provenance_id, job_id, finding_id, provider, model, prompt_name, prompt_version,
  input_hash, output_hash, tokens_in, tokens_out, latency_ms, created_at
FROM llm_provenance WHERE finding_id=$1 ORDER BY created_at DESC`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []LLMProvenance
	for rows.Next() {
		var pr LLMProvenance
		if err := rows.Scan(&pr.ProvenanceID, &pr.JobID, &pr.FindingID, &pr.Provider, &pr.Model,
			&pr.PromptName, &pr.PromptVersion, &pr.InputHash, &pr.OutputHash,
			&pr.TokensIn, &pr.TokensOut, &pr.LatencyMS, &pr.CreatedAt); err != nil {
			return nil, err
		}
		list = append(list, pr)
	}
	return list, rows.Err()
}

// GetLLMUsage rolls up token/latency usage per model from llm_provenance and job
// outcomes from llm_analysis_jobs (LLM-023). Pricing is applied by the caller.
func (p *Postgres) GetLLMUsage(ctx context.Context) (*LLMUsage, error) {
	out := &LLMUsage{JobsByStatus: map[string]int{}}

	rows, err := p.pool.Query(ctx, `
SELECT COALESCE(NULLIF(model,''),'(unknown)') AS model,
       COUNT(*),
       COALESCE(SUM(tokens_in),0),
       COALESCE(SUM(tokens_out),0),
       COALESCE(ROUND(AVG(latency_ms)),0)
FROM llm_provenance
GROUP BY 1
ORDER BY COUNT(*) DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var m LLMModelUsage
		if err := rows.Scan(&m.Model, &m.Calls, &m.TokensIn, &m.TokensOut, &m.AvgLatencyMS); err != nil {
			return nil, err
		}
		out.ByModel = append(out.ByModel, m)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	jrows, err := p.pool.Query(ctx, `SELECT status, COUNT(*) FROM llm_analysis_jobs GROUP BY status`)
	if err != nil {
		return nil, err
	}
	defer jrows.Close()
	for jrows.Next() {
		var status string
		var n int
		if err := jrows.Scan(&status, &n); err != nil {
			return nil, err
		}
		out.JobsByStatus[status] = n
	}
	return out, jrows.Err()
}

// ---------------------------------------------------------------------------
// Agility Metrics
// ---------------------------------------------------------------------------

func (p *Postgres) UpsertAgilityMetrics(ctx context.Context, m *AgilityMetrics) error {
	if m.MetricID == "" {
		m.MetricID = uuid.NewString()
	}
	_, err := p.pool.Exec(ctx, `
INSERT INTO agility_metrics (metric_id, host_uuid, measurement_date, ttsa_days, hardcode_index,
  negotiation_coverage, profile_adoption_latency_days, blast_radius_score, measured_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,now())
ON CONFLICT (host_uuid, measurement_date) DO UPDATE SET
  ttsa_days = EXCLUDED.ttsa_days,
  hardcode_index = EXCLUDED.hardcode_index,
  negotiation_coverage = EXCLUDED.negotiation_coverage,
  profile_adoption_latency_days = EXCLUDED.profile_adoption_latency_days,
  blast_radius_score = EXCLUDED.blast_radius_score,
  measured_at = now()`,
		m.MetricID, m.HostUUID, m.MeasurementDate.Format("2006-01-02"),
		m.TTSADays, m.HardcodeIndex, m.NegotiationCoverage,
		m.ProfileAdoptionLatencyDays, m.BlastRadiusScore)
	return err
}

func (p *Postgres) GetAgilityMetrics(ctx context.Context, hostUUID string) (*AgilityMetrics, error) {
	var m AgilityMetrics
	err := p.pool.QueryRow(ctx, `
SELECT metric_id, host_uuid, measurement_date, ttsa_days, hardcode_index, negotiation_coverage,
  profile_adoption_latency_days, blast_radius_score, measured_at
FROM agility_metrics WHERE host_uuid=$1 ORDER BY measurement_date DESC LIMIT 1`, hostUUID).Scan(
		&m.MetricID, &m.HostUUID, &m.MeasurementDate, &m.TTSADays, &m.HardcodeIndex,
		&m.NegotiationCoverage, &m.ProfileAdoptionLatencyDays, &m.BlastRadiusScore, &m.MeasuredAt)
	if err != nil {
		return nil, err
	}
	return &m, nil
}

func (p *Postgres) GetFleetAgilityMetrics(ctx context.Context) ([]AgilityMetrics, error) {
	rows, err := p.pool.Query(ctx, `
SELECT DISTINCT ON (host_uuid) metric_id, host_uuid, measurement_date, ttsa_days, hardcode_index,
  negotiation_coverage, profile_adoption_latency_days, blast_radius_score, measured_at
FROM agility_metrics ORDER BY host_uuid, measurement_date DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []AgilityMetrics
	for rows.Next() {
		var m AgilityMetrics
		if err := rows.Scan(&m.MetricID, &m.HostUUID, &m.MeasurementDate, &m.TTSADays, &m.HardcodeIndex,
			&m.NegotiationCoverage, &m.ProfileAdoptionLatencyDays, &m.BlastRadiusScore, &m.MeasuredAt); err != nil {
			return nil, err
		}
		list = append(list, m)
	}
	return list, rows.Err()
}

// ---------------------------------------------------------------------------
// Wave Plans
// ---------------------------------------------------------------------------

func (p *Postgres) CreateWavePlan(ctx context.Context, plan *WavePlan) error {
	if plan.PlanID == "" {
		plan.PlanID = uuid.NewString()
	}
	assetIDs, _ := json.Marshal(plan.AssetIDs)
	algTargets, _ := json.Marshal(plan.AlgorithmTargets)
	dependsOn, _ := json.Marshal(nonNilSlice(plan.DependsOn))
	canaryTargets := plan.CanaryTargets
	if canaryTargets == nil {
		canaryTargets = []string{}
	}
	// The migration-25 CHECK constraint only permits auto/operator/admin; the
	// planner treats "" as "use the default", so coerce it to the column default
	// here rather than sending '' (which would violate the constraint).
	plan.ApprovalPolicy = defaultApprovalPolicy(plan.ApprovalPolicy)
	if plan.TenantID == "" {
		plan.TenantID = "default"
	}
	_, err := p.pool.Exec(ctx, `
INSERT INTO wave_plans (plan_id, name, description, wave_number, asset_ids, algorithm_targets,
  start_date, target_date, status, created_by, created_at, updated_at,
  canary_targets, maintenance_window, approval_policy,
  budget_hours, actual_hours, component_count, depends_on, tenant_id,
  rolled_back_at, rolled_back_by, rollback_reason, canary_decision, canary_evaluated_at)
VALUES ($1,$2,$3,$4,$5::jsonb,$6::jsonb,$7,$8,$9,$10,now(),now(),$11,$12,$13,$14,$15,$16,$17::jsonb,$18,$19,$20,$21,$22,$23)
ON CONFLICT (plan_id) DO NOTHING`,
		plan.PlanID, plan.Name, plan.Description, plan.WaveNumber,
		string(assetIDs), string(algTargets),
		plan.StartDate, plan.TargetDate, plan.Status, plan.CreatedBy,
		canaryTargets, plan.MaintenanceWindow, plan.ApprovalPolicy,
		plan.BudgetHours, plan.ActualHours, plan.ComponentCount, string(dependsOn), plan.TenantID,
		plan.RolledBackAt, plan.RolledBackBy, plan.RollbackReason, plan.CanaryDecision, plan.CanaryEvaluatedAt)
	return err
}

// nonNilSlice returns an empty slice for nil so JSON marshals to [] not null.
func nonNilSlice(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// defaultApprovalPolicy coerces an empty approval policy to the wave_plans
// column default ("operator"), satisfying the CHECK constraint that only
// permits auto/operator/admin.
func defaultApprovalPolicy(p string) string {
	if p == "" {
		return "operator"
	}
	return p
}

func (p *Postgres) GetWavePlans(ctx context.Context, tenantID string) ([]WavePlan, error) {
	// Tenant scope (WP-020): wave plans belong to a tenant; an empty tenant lists all
	// (preserves single-tenant behavior). The list is the chokepoint the planner's
	// update/delete/graph paths read through, so scoping here also blocks cross-tenant
	// mutation by plan_id (the plan simply won't be found in the caller's tenant).
	where := ""
	args := []any{}
	if tenantID != "" {
		args = append(args, tenantID)
		where = " WHERE tenant_id=$1"
	}
	rows, err := p.pool.Query(ctx, `
SELECT plan_id, name, description, wave_number, asset_ids, algorithm_targets,
  start_date, target_date, status, created_by, created_at, updated_at,
  COALESCE(canary_targets, '{}'), COALESCE(maintenance_window, ''), COALESCE(approval_policy, 'operator'),
  COALESCE(budget_hours, 0), COALESCE(actual_hours, 0), COALESCE(component_count, 0),
  COALESCE(depends_on, '[]'::jsonb), COALESCE(tenant_id, 'default'),
  rolled_back_at, COALESCE(rolled_back_by, ''), COALESCE(rollback_reason, ''),
  COALESCE(canary_decision, ''), canary_evaluated_at
FROM wave_plans`+where+` ORDER BY wave_number, created_at`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var plans []WavePlan
	for rows.Next() {
		var wp WavePlan
		var assetIDs, algTargets, dependsOn []byte
		if err := rows.Scan(&wp.PlanID, &wp.Name, &wp.Description, &wp.WaveNumber,
			&assetIDs, &algTargets, &wp.StartDate, &wp.TargetDate,
			&wp.Status, &wp.CreatedBy, &wp.CreatedAt, &wp.UpdatedAt,
			&wp.CanaryTargets, &wp.MaintenanceWindow, &wp.ApprovalPolicy,
			&wp.BudgetHours, &wp.ActualHours, &wp.ComponentCount, &dependsOn, &wp.TenantID,
			&wp.RolledBackAt, &wp.RolledBackBy, &wp.RollbackReason, &wp.CanaryDecision, &wp.CanaryEvaluatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(assetIDs, &wp.AssetIDs)
		_ = json.Unmarshal(algTargets, &wp.AlgorithmTargets)
		_ = json.Unmarshal(dependsOn, &wp.DependsOn)
		// Serialize empty list fields as [] not null so clients can map/.length them
		// safely (a plan created with no assets/targets otherwise crashes the UI).
		if wp.AssetIDs == nil {
			wp.AssetIDs = []string{}
		}
		if wp.AlgorithmTargets == nil {
			wp.AlgorithmTargets = []string{}
		}
		if wp.DependsOn == nil {
			wp.DependsOn = []string{}
		}
		plans = append(plans, wp)
	}
	return plans, rows.Err()
}

func (p *Postgres) UpdateWavePlan(ctx context.Context, plan *WavePlan) error {
	assetIDs, _ := json.Marshal(plan.AssetIDs)
	algTargets, _ := json.Marshal(plan.AlgorithmTargets)
	dependsOn, _ := json.Marshal(nonNilSlice(plan.DependsOn))
	canaryTargets := plan.CanaryTargets
	if canaryTargets == nil {
		canaryTargets = []string{}
	}
	plan.ApprovalPolicy = defaultApprovalPolicy(plan.ApprovalPolicy)
	_, err := p.pool.Exec(ctx, `
UPDATE wave_plans SET name=$2, description=$3, wave_number=$4, asset_ids=$5::jsonb,
  algorithm_targets=$6::jsonb, start_date=$7, target_date=$8, status=$9,
  canary_targets=$10, maintenance_window=$11, approval_policy=$12,
  budget_hours=$13, actual_hours=$14, component_count=$15, depends_on=$16::jsonb,
  rolled_back_at=$17, rolled_back_by=$18, rollback_reason=$19,
  canary_decision=$20, canary_evaluated_at=$21, updated_at=now()
WHERE plan_id=$1`,
		plan.PlanID, plan.Name, plan.Description, plan.WaveNumber,
		string(assetIDs), string(algTargets), plan.StartDate, plan.TargetDate, plan.Status,
		canaryTargets, plan.MaintenanceWindow, plan.ApprovalPolicy,
		plan.BudgetHours, plan.ActualHours, plan.ComponentCount, string(dependsOn),
		plan.RolledBackAt, plan.RolledBackBy, plan.RollbackReason,
		plan.CanaryDecision, plan.CanaryEvaluatedAt)
	return err
}

func (p *Postgres) DeleteWavePlan(ctx context.Context, planID string) error {
	_, err := p.pool.Exec(ctx, `DELETE FROM wave_plans WHERE plan_id=$1`, planID)
	return err
}

func (p *Postgres) RecordLifecycleEvent(ctx context.Context, evt *FindingLifecycleEvent) error {
	_, err := p.pool.Exec(ctx, `
INSERT INTO finding_lifecycle_events (event_id, finding_id, host_uuid, event_type, from_status, to_status, actor, reason, occurred_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, now())
ON CONFLICT (event_id) DO NOTHING`,
		evt.EventID, evt.FindingID, evt.HostUUID, evt.EventType,
		evt.FromStatus, evt.ToStatus, evt.Actor, evt.Reason)
	return err
}

func (p *Postgres) ListLifecycleEvents(ctx context.Context, findingID string) ([]FindingLifecycleEvent, error) {
	rows, err := p.pool.Query(ctx, `
SELECT event_id, finding_id, host_uuid, event_type, from_status, to_status, actor, reason, occurred_at
FROM finding_lifecycle_events
WHERE finding_id = $1
ORDER BY occurred_at ASC`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var events []FindingLifecycleEvent
	for rows.Next() {
		var e FindingLifecycleEvent
		if err := rows.Scan(&e.EventID, &e.FindingID, &e.HostUUID, &e.EventType,
			&e.FromStatus, &e.ToStatus, &e.Actor, &e.Reason, &e.OccurredAt); err != nil {
			return nil, err
		}
		events = append(events, e)
	}
	return events, rows.Err()
}

// TenantLifecycleEvents returns lifecycle events for all findings belonging to
// assets in the given tenant since the supplied timestamp (remediation
// analytics/SLA history). Results are ordered chronologically.
func (p *Postgres) TenantLifecycleEvents(ctx context.Context, tenantID string, since time.Time) ([]FindingLifecycleEvent, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	rows, err := p.pool.Query(ctx, `
SELECT e.event_id, e.finding_id, e.host_uuid, e.event_type, e.from_status, e.to_status, e.actor, e.reason, e.occurred_at
FROM finding_lifecycle_events e
JOIN assets a ON a.host_uuid = e.host_uuid
WHERE a.tenant_id = $1 AND e.occurred_at >= $2
ORDER BY e.occurred_at ASC`, tenantID, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var events []FindingLifecycleEvent
	for rows.Next() {
		var e FindingLifecycleEvent
		if err := rows.Scan(&e.EventID, &e.FindingID, &e.HostUUID, &e.EventType,
			&e.FromStatus, &e.ToStatus, &e.Actor, &e.Reason, &e.OccurredAt); err != nil {
			return nil, err
		}
		events = append(events, e)
	}
	return events, rows.Err()
}

// ---------------------------------------------------------------------------
// TLS Certificate Health (WP-018)
// ---------------------------------------------------------------------------

func (p *Postgres) GetCertHealth(ctx context.Context) (*CertHealth, error) {
	var h CertHealth
	err := p.pool.QueryRow(ctx, `
SELECT
  COUNT(*) FILTER (WHERE not_after < now()) AS expired,
  COUNT(*) FILTER (WHERE not_after >= now() AND not_after < now() + interval '30 days') AS expiring_30,
  COUNT(*) FILTER (WHERE not_after >= now() AND not_after < now() + interval '90 days') AS expiring_90,
  COUNT(*) AS total
FROM tls_certificates`).Scan(&h.Expired, &h.Expiring30, &h.Expiring90, &h.TotalTracked)
	if err != nil {
		return nil, err
	}
	return &h, nil
}

func (p *Postgres) GetCertHealthForTenant(ctx context.Context, tenantID string) (*CertHealth, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	var h CertHealth
	err := p.pool.QueryRow(ctx, `
SELECT
  COUNT(*) FILTER (WHERE c.not_after < now()) AS expired,
  COUNT(*) FILTER (WHERE c.not_after >= now() AND c.not_after < now() + interval '30 days') AS expiring_30,
  COUNT(*) FILTER (WHERE c.not_after >= now() AND c.not_after < now() + interval '90 days') AS expiring_90,
  COUNT(*) AS total
FROM tls_certificates c
JOIN assets a ON a.host_uuid = c.host_uuid
WHERE a.tenant_id = $1`, tenantID).Scan(&h.Expired, &h.Expiring30, &h.Expiring90, &h.TotalTracked)
	if err != nil {
		return nil, err
	}
	return &h, nil
}

func scanCertificates(rows pgx.Rows) ([]TLSCertificate, error) {
	out := []TLSCertificate{}
	for rows.Next() {
		var c TLSCertificate
		if err := rows.Scan(&c.CertID, &c.HostUUID, &c.Hostname, &c.Target, &c.ProtocolVersion,
			&c.CipherSuite, &c.Subject, &c.Issuer, &c.NotAfter, &c.LastSeenAt, &c.ScanID); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// ListCertificatesForTenant returns the caller tenant's discovered TLS
// certificates ordered by soonest expiry (unknown expiry last), then cert id.
func (p *Postgres) ListCertificatesForTenant(ctx context.Context, tenantID string) ([]TLSCertificate, error) {
	if tenantID == "" {
		tenantID = "default"
	}
	rows, err := p.pool.Query(ctx, `
SELECT c.cert_id, c.host_uuid, a.hostname, c.target, c.protocol_version, c.cipher_suite,
       c.subject, c.issuer, c.not_after, c.last_seen_at, c.scan_id
FROM tls_certificates c
JOIN assets a ON a.host_uuid = c.host_uuid
WHERE a.tenant_id = $1
ORDER BY c.not_after ASC NULLS LAST, c.cert_id`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanCertificates(rows)
}

// ListExpiringCertificates returns certificates across all tenants that are
// already expired or expire within withinDays days, for expiry alerting.
func (p *Postgres) ListExpiringCertificates(ctx context.Context, withinDays int) ([]TenantCertificate, error) {
	if withinDays <= 0 {
		withinDays = 90
	}
	rows, err := p.pool.Query(ctx, `
SELECT a.tenant_id, c.cert_id, c.host_uuid, a.hostname, c.target, c.protocol_version, c.cipher_suite,
       c.subject, c.issuer, c.not_after, c.last_seen_at, c.scan_id
FROM tls_certificates c
JOIN assets a ON a.host_uuid = c.host_uuid
WHERE c.not_after IS NOT NULL
  AND c.not_after < now() + ($1 * interval '1 day')
ORDER BY a.tenant_id, c.not_after, c.cert_id`, withinDays)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TenantCertificate{}
	for rows.Next() {
		var tc TenantCertificate
		c := &tc.Certificate
		if err := rows.Scan(&tc.TenantID, &c.CertID, &c.HostUUID, &c.Hostname, &c.Target, &c.ProtocolVersion,
			&c.CipherSuite, &c.Subject, &c.Issuer, &c.NotAfter, &c.LastSeenAt, &c.ScanID); err != nil {
			return nil, err
		}
		out = append(out, tc)
	}
	return out, rows.Err()
}

// CrisisResponseMetrics aggregates tenant crisis plans/actions into metrics
// suitable for Prometheus gauges: status counts, active containment, auto
// actions without a command, critical affected services, pending linked cases
// and the oldest open plan age.
func (p *Postgres) CrisisResponseMetrics(ctx context.Context) ([]CrisisTenantMetrics, error) {
	byTenant := map[string]*CrisisTenantMetrics{}
	ensure := func(id string) *CrisisTenantMetrics {
		if id == "" {
			id = "default"
		}
		if m, ok := byTenant[id]; ok {
			return m
		}
		m := &CrisisTenantMetrics{
			TenantID: id, PlansByStatus: map[string]int64{}, ActionsByStatus: map[string]int64{},
		}
		byTenant[id] = m
		return m
	}

	rows, err := p.pool.Query(ctx, `SELECT COALESCE(NULLIF(tenant_id,''),'default'), status, count(*)
FROM crisis_plans GROUP BY 1,2`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var tenant, status string
		var count int64
		if err := rows.Scan(&tenant, &status, &count); err != nil {
			rows.Close()
			return nil, err
		}
		ensure(tenant).PlansByStatus[status] = count
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	actionRows, err := p.pool.Query(ctx, `SELECT COALESCE(NULLIF(tenant_id,''),'default'), status, count(*)
FROM crisis_actions GROUP BY 1,2`)
	if err != nil {
		return nil, err
	}
	for actionRows.Next() {
		var tenant, status string
		var count int64
		if err := actionRows.Scan(&tenant, &status, &count); err != nil {
			actionRows.Close()
			return nil, err
		}
		ensure(tenant).ActionsByStatus[status] = count
	}
	actionRows.Close()
	if err := actionRows.Err(); err != nil {
		return nil, err
	}

	aggRows, err := p.pool.Query(ctx, `SELECT COALESCE(NULLIF(tenant_id,''),'default'),
  count(*) FILTER (WHERE COALESCE(containment_policy_version,'') <> ''),
  COALESCE(MAX(EXTRACT(EPOCH FROM now() - created_at)) FILTER (WHERE status IN ('active','mitigating'))::bigint, 0)
FROM crisis_plans GROUP BY 1`)
	if err != nil {
		return nil, err
	}
	for aggRows.Next() {
		var tenant string
		var active int64
		var oldest int64
		if err := aggRows.Scan(&tenant, &active, &oldest); err != nil {
			aggRows.Close()
			return nil, err
		}
		m := ensure(tenant)
		m.ContainmentActive = active
		m.OldestOpenPlanAgeSeconds = oldest
	}
	aggRows.Close()
	if err := aggRows.Err(); err != nil {
		return nil, err
	}

	autoRows, err := p.pool.Query(ctx, `SELECT COALESCE(NULLIF(tenant_id,''),'default'), count(*)
FROM crisis_actions
WHERE automation='auto' AND COALESCE(command_id,'')='' AND status NOT IN ('done','dismissed')
GROUP BY 1`)
	if err != nil {
		return nil, err
	}
	for autoRows.Next() {
		var tenant string
		var count int64
		if err := autoRows.Scan(&tenant, &count); err != nil {
			autoRows.Close()
			return nil, err
		}
		ensure(tenant).AutoActionsPendingCommand = count
	}
	autoRows.Close()
	if err := autoRows.Err(); err != nil {
		return nil, err
	}

	caseRows, err := p.pool.Query(ctx, `SELECT COALESCE(NULLIF(tenant_id,''),'default'), count(*)
FROM crisis_actions
WHERE COALESCE(case_id,'') <> '' AND status NOT IN ('done','dismissed')
GROUP BY 1`)
	if err != nil {
		return nil, err
	}
	for caseRows.Next() {
		var tenant string
		var count int64
		if err := caseRows.Scan(&tenant, &count); err != nil {
			caseRows.Close()
			return nil, err
		}
		ensure(tenant).PendingLinkedCases = count
	}
	caseRows.Close()
	if err := caseRows.Err(); err != nil {
		return nil, err
	}

	slaRows, err := p.pool.Query(ctx, `SELECT COALESCE(NULLIF(a.tenant_id,''),'default'), count(*)
FROM crisis_actions a
JOIN crisis_plans p ON p.plan_id = a.plan_id AND p.tenant_id = a.tenant_id
LEFT JOIN case_sla_policies c ON c.tenant_id = a.tenant_id
  AND c.priority = CASE upper(COALESCE(a.priority_level,''))
    WHEN 'P0' THEN 'critical' WHEN 'P1' THEN 'high' WHEN 'P2' THEN 'medium' ELSE 'low' END
WHERE a.status NOT IN ('done','dismissed')
  AND now() > p.created_at + (
    COALESCE(NULLIF(c.resolution_hours, 0), CASE upper(COALESCE(a.priority_level,''))
      WHEN 'P0' THEN 4 WHEN 'P1' THEN 24 WHEN 'P2' THEN 72 ELSE 168 END) * INTERVAL '1 hour'
  )
GROUP BY 1`)
	if err != nil {
		return nil, err
	}
	for slaRows.Next() {
		var tenant string
		var count int64
		if err := slaRows.Scan(&tenant, &count); err != nil {
			slaRows.Close()
			return nil, err
		}
		ensure(tenant).SLABreachedActions = count
	}
	slaRows.Close()
	if err := slaRows.Err(); err != nil {
		return nil, err
	}

	serviceRows, err := p.pool.Query(ctx, `SELECT COALESCE(NULLIF(p.tenant_id,''),'default'), count(*)
FROM crisis_plans p, jsonb_array_elements(p.business_services) svc
WHERE p.status <> 'resolved' AND lower(COALESCE(svc->>'criticality','')) = 'critical'
GROUP BY 1`)
	if err != nil {
		return nil, err
	}
	for serviceRows.Next() {
		var tenant string
		var count int64
		if err := serviceRows.Scan(&tenant, &count); err != nil {
			serviceRows.Close()
			return nil, err
		}
		ensure(tenant).CriticalBusinessServicesAffected = count
	}
	serviceRows.Close()
	if err := serviceRows.Err(); err != nil {
		return nil, err
	}

	ids := make([]string, 0, len(byTenant))
	for id := range byTenant {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]CrisisTenantMetrics, 0, len(ids))
	for _, id := range ids {
		out = append(out, *byTenant[id])
	}
	return out, nil
}

func (p *Postgres) OperationalMetrics(ctx context.Context) (*OperationalMetrics, error) {
	out := &OperationalMetrics{}
	tenantIdx := map[string]int{}
	ensureTenant := func(id string) int {
		if id == "" {
			id = "default"
		}
		if idx, ok := tenantIdx[id]; ok {
			return idx
		}
		out.Tenants = append(out.Tenants, TenantMetric{TenantID: id})
		idx := len(out.Tenants) - 1
		tenantIdx[id] = idx
		return idx
	}

	rows, err := p.pool.Query(ctx, `
SELECT COALESCE(a.tenant_id,'default') AS tenant,
       COUNT(DISTINCT a.host_uuid) AS assets,
       COUNT(f.finding_id) FILTER (WHERE f.status='open') AS open_findings,
       COUNT(f.finding_id) FILTER (WHERE f.status='open' AND f.severity>=5) AS critical_open,
       COUNT(f.finding_id) FILTER (WHERE f.status='open' AND f.severity=4) AS high_open
FROM assets a
LEFT JOIN crypto_findings f ON f.host_uuid = a.host_uuid
WHERE a.managed_agent = true
GROUP BY 1
ORDER BY 1`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var tm TenantMetric
		if err := rows.Scan(&tm.TenantID, &tm.Assets, &tm.OpenFindings, &tm.CriticalOpen, &tm.HighOpen); err != nil {
			rows.Close()
			return nil, err
		}
		idx := ensureTenant(tm.TenantID)
		out.Tenants[idx].Assets = tm.Assets
		out.Tenants[idx].OpenFindings = tm.OpenFindings
		out.Tenants[idx].CriticalOpen = tm.CriticalOpen
		out.Tenants[idx].HighOpen = tm.HighOpen
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	routeRows, err := p.pool.Query(ctx, `SELECT tenant_id, COUNT(*) FROM notification_routes GROUP BY tenant_id ORDER BY tenant_id`)
	if err != nil {
		return nil, err
	}
	for routeRows.Next() {
		var tenant string
		var count int64
		if err := routeRows.Scan(&tenant, &count); err != nil {
			routeRows.Close()
			return nil, err
		}
		out.Tenants[ensureTenant(tenant)].NotificationRoutes = count
	}
	routeRows.Close()
	if err := routeRows.Err(); err != nil {
		return nil, err
	}

	addQueueRows := func(queue, query string) error {
		qrows, err := p.pool.Query(ctx, query)
		if err != nil {
			return err
		}
		defer qrows.Close()
		for qrows.Next() {
			var state string
			var count int64
			if err := qrows.Scan(&state, &count); err != nil {
				return err
			}
			out.Queues = append(out.Queues, QueueMetric{Queue: queue, State: state, Count: count})
		}
		return qrows.Err()
	}
	if err := addQueueRows("agent_commands", `SELECT status, COUNT(*) FROM agent_commands GROUP BY status ORDER BY status`); err != nil {
		return nil, err
	}
	if err := addQueueRows("llm_jobs", `SELECT status, COUNT(*) FROM llm_analysis_jobs GROUP BY status ORDER BY status`); err != nil {
		return nil, err
	}
	if err := addQueueRows("notification_deliveries", `SELECT status, COUNT(*) FROM notification_deliveries GROUP BY status ORDER BY status`); err != nil {
		return nil, err
	}

	migRows, err := p.pool.Query(ctx, `SELECT state, COUNT(*) FROM migration_transactions GROUP BY state ORDER BY state`)
	if err != nil {
		return nil, err
	}
	for migRows.Next() {
		var state int
		var count int64
		if err := migRows.Scan(&state, &count); err != nil {
			migRows.Close()
			return nil, err
		}
		out.Queues = append(out.Queues, QueueMetric{Queue: "migration_commands", State: migrationStateLabel(state), Count: count})
	}
	migRows.Close()
	if err := migRows.Err(); err != nil {
		return nil, err
	}

	_ = p.pool.QueryRow(ctx, `SELECT COALESCE(MAX(EXTRACT(EPOCH FROM (now()-received_at))),0)
FROM (SELECT received_at FROM telemetry_payloads ORDER BY received_at DESC LIMIT 100) recent`).Scan(&out.IngestLagSeconds)
	_ = p.pool.QueryRow(ctx, `SELECT COALESCE(reltuples::bigint, 0) FROM pg_class WHERE relname='agent_progress_events'`).Scan(&out.ProgressEventsEstimate)
	return out, nil
}

func migrationStateLabel(state int) string {
	switch state {
	case 1:
		return "pending"
	case 2:
		return "locked"
	case 3:
		return "applying"
	case 4:
		return "validating"
	case 5:
		return "rolling_back"
	case 6:
		return "succeeded"
	case 7:
		return "failed"
	default:
		return "unknown"
	}
}
