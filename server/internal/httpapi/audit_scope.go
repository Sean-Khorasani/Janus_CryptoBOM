package httpapi

import (
	"context"
	"net/http"

	"github.com/janus-cbom/janus/server/internal/config"
	"github.com/janus-cbom/janus/server/internal/store"
)

// insertAuditFor appends an audit entry scoped to the request's tenant (or the
// default tenant when the caller has no tenant context).
func insertAuditFor(ctx context.Context, st store.Store, al *store.AuditLog) {
	if al.TenantID == "" {
		tenant := TenantFromContext(ctx)
		if tenant == "" {
			tenant = config.DefaultTenant
		}
		al.TenantID = tenant
	}
	_ = st.InsertAuditLog(ctx, al)
}

func (a *API) insertAudit(r *http.Request, al *store.AuditLog) {
	insertAuditFor(r.Context(), a.store, al)
}
