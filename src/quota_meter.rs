use std::collections::BTreeMap;

use fang::json::JsonValue;

use crate::verified_kernel::quota_kernel;

#[derive(Debug, Clone)]
pub struct TenantQuota {
    pub soft: u64,
    pub hard: u64,
    pub used: u64,
    pub unit_price_cents: u64,
}

/// Multi-tenant quota & metering manager governed by `quota_kernel`.
#[derive(Debug, Clone, Default)]
pub struct QuotaManager {
    pub tenants: BTreeMap<String, TenantQuota>,
}

impl QuotaManager {
    pub fn set_quota(&mut self, tenant: impl Into<String>, soft: u64, hard: u64, unit_price_cents: u64) {
        let s = soft.min(hard);
        self.tenants.insert(tenant.into(), TenantQuota { soft: s, hard, used: 0, unit_price_cents });
    }

    pub fn record_usage(&mut self, tenant: &str, amount: u64) -> Result<JsonValue, String> {
        let t = self.tenants.get_mut(tenant).ok_or_else(|| format!("unknown tenant '{}'", tenant))?;
        let next = t.used.saturating_add(amount);
        let status = quota_kernel::quota_status(next, t.soft, t.hard);
        let allowed = status != quota_kernel::QUOTA_HARD;
        if allowed {
            t.used = next;
        }
        let status_name = match status {
            quota_kernel::QUOTA_OK => "ok",
            quota_kernel::QUOTA_SOFT => "soft_limit",
            _ => "hard_limit_blocked",
        };
        let overage = t.used.saturating_sub(t.soft);
        let billing_cents = t.used.saturating_mul(t.unit_price_cents);
        Ok(JsonValue::obj(vec![
            ("ok", JsonValue::Bool(allowed)),
            ("tenant", JsonValue::Str(tenant.into())),
            ("status", JsonValue::Str(status_name.into())),
            ("used", JsonValue::Int(t.used as i64)),
            ("overage", JsonValue::Int(overage as i64)),
            ("billing_cents", JsonValue::Int(billing_cents as i64)),
        ]))
    }
}
