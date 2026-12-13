//! DNS checks: CAA, SPF and DMARC policy records, plus the observed records as evidence.

use katia_core::result::RiskLevel;

use super::{ev, unavailable};
use crate::dns::DnsReport;
use crate::model::{CheckResult, CheckStatus};

const CATEGORY: &str = "dns";
const REF_RFC8659: &str = "https://www.rfc-editor.org/rfc/rfc8659";
const REF_RFC7208: &str = "https://www.rfc-editor.org/rfc/rfc7208";
const REF_RFC7489: &str = "https://www.rfc-editor.org/rfc/rfc7489";

/// Evaluates all DNS checks for an observed report.
pub fn evaluate(report: &DnsReport) -> Vec<CheckResult> {
    vec![records(report), caa(report), spf(report), dmarc(report)]
}

fn records(report: &DnsReport) -> CheckResult {
    let addresses: Vec<String> = report.addresses.iter().map(ToString::to_string).collect();
    let mut evidence = vec![ev("Direcciones", addresses.join(", "), "local:dns")];
    match &report.mx {
        Some(mx) if !mx.is_empty() => evidence.push(ev("MX", mx.join("; "), "local:dns")),
        Some(_) => evidence.push(ev("MX", "sin registros", "local:dns")),
        None => evidence.push(ev("MX", "consulta fallida", "local:dns")),
    }
    CheckResult::new(
        "dns_records",
        CATEGORY,
        "Registros DNS públicos",
        CheckStatus::Info,
        format!(
            "El dominio resuelve a {} dirección(es) IP públicas.",
            report.addresses.len()
        ),
    )
    .confirmed()
    .evidence(evidence)
}

fn caa(report: &DnsReport) -> CheckResult {
    let id = "dns_caa";
    let title = "Registros CAA";
    let refs = [REF_RFC8659];
    match &report.caa {
        None => unavailable(id, CATEGORY, title, "la consulta DNS ha fallado"),
        Some(records) if records.is_empty() => CheckResult::new(
            id,
            CATEGORY,
            title,
            CheckStatus::Info,
            "No hay registros CAA: cualquier autoridad de certificación puede emitir certificados para el dominio.",
        )
        .confirmed()
        .recommend("Publica un registro CAA que indique solo tu autoridad de certificación.")
        .references(&refs),
        Some(records) => CheckResult::new(
            id,
            CATEGORY,
            title,
            CheckStatus::Pass,
            format!("Hay {} registro(s) CAA que limitan la emisión de certificados.", records.len()),
        )
        .confirmed()
        .evidence(records.iter().map(|record| ev("CAA", record.clone(), "local:dns")).collect())
        .references(&refs),
    }
}

fn spf(report: &DnsReport) -> CheckResult {
    let id = "dns_spf";
    let title = "Política SPF";
    let refs = [REF_RFC7208];
    let Some(records) = &report.txt else {
        return unavailable(id, CATEGORY, title, "la consulta DNS ha fallado");
    };
    let Some(spf) = records
        .iter()
        .find(|record| record.to_ascii_lowercase().starts_with("v=spf1"))
    else {
        return CheckResult::new(
            id,
            CATEGORY,
            title,
            CheckStatus::Warning,
            "No hay registro SPF en el dominio.",
        )
        .severity(RiskLevel::Low)
        .confirmed()
        .evidence(vec![ev("SPF", "ausente", "local:dns")])
        .recommend("Si el dominio envía correo, publica SPF; si no lo envía, publica v=spf1 -all.")
        .references(&refs);
    };
    let evidence = vec![ev("SPF", spf.clone(), "local:dns")];
    let all = spf.split_whitespace().find(|token| {
        token
            .trim_start_matches(['+', '-', '~', '?'])
            .eq_ignore_ascii_case("all")
    });
    match all {
        Some(token) if token.starts_with('-') => CheckResult::new(
            id,
            CATEGORY,
            title,
            CheckStatus::Pass,
            "SPF termina en -all (rechazo estricto).",
        )
        .confirmed()
        .evidence(evidence)
        .references(&refs),
        Some(token) if token.starts_with('~') => CheckResult::new(
            id,
            CATEGORY,
            title,
            CheckStatus::Info,
            "SPF termina en ~all (softfail).",
        )
        .confirmed()
        .evidence(evidence)
        .recommend("Considera -all si el dominio no envía correo desde otros orígenes.")
        .references(&refs),
        Some(token) if token.starts_with('?') => CheckResult::new(
            id,
            CATEGORY,
            title,
            CheckStatus::Warning,
            "SPF termina en ?all (neutral): no aporta protección.",
        )
        .severity(RiskLevel::Medium)
        .confirmed()
        .evidence(evidence)
        .recommend("Usa -all o ~all.")
        .references(&refs),
        Some(token) => CheckResult::new(
            id,
            CATEGORY,
            title,
            CheckStatus::Fail,
            format!("SPF termina en {token}: cualquiera puede enviar correo como el dominio."),
        )
        .severity(RiskLevel::High)
        .confirmed()
        .evidence(evidence)
        .recommend("Cambia el mecanismo final a -all.")
        .references(&refs),
        None => CheckResult::new(
            id,
            CATEGORY,
            title,
            CheckStatus::Warning,
            "SPF no define un mecanismo final 'all'.",
        )
        .severity(RiskLevel::Medium)
        .confirmed()
        .evidence(evidence)
        .recommend("Termina la política con -all.")
        .references(&refs),
    }
}

fn dmarc(report: &DnsReport) -> CheckResult {
    let id = "dns_dmarc";
    let title = "Política DMARC";
    let refs = [REF_RFC7489];
    let Some(records) = &report.dmarc else {
        return unavailable(id, CATEGORY, title, "la consulta DNS ha fallado");
    };
    let Some(dmarc) = records
        .iter()
        .find(|record| record.to_ascii_lowercase().starts_with("v=dmarc1"))
    else {
        return CheckResult::new(id, CATEGORY, title, CheckStatus::Warning, "No hay registro DMARC en _dmarc.")
            .severity(RiskLevel::Medium)
            .confirmed()
            .evidence(vec![ev("DMARC", "ausente", "local:dns")])
            .recommend("Publica un registro DMARC; empieza con p=none para recoger informes y luego endurece a quarantine o reject.")
            .references(&refs);
    };
    let evidence = vec![ev("DMARC", dmarc.clone(), "local:dns")];
    let policy = dmarc
        .split(';')
        .map(str::trim)
        .find_map(|tag| tag.strip_prefix("p=").or_else(|| tag.strip_prefix("P=")))
        .map(|value| value.trim().to_ascii_lowercase());
    match policy.as_deref() {
        Some("reject") | Some("quarantine") => CheckResult::new(
            id,
            CATEGORY,
            title,
            CheckStatus::Pass,
            format!("DMARC aplica p={}.", policy.unwrap_or_default()),
        )
        .confirmed()
        .evidence(evidence)
        .references(&refs),
        Some("none") => CheckResult::new(
            id,
            CATEGORY,
            title,
            CheckStatus::Warning,
            "DMARC está en modo de supervisión (p=none): no bloquea la suplantación.",
        )
        .severity(RiskLevel::Low)
        .confirmed()
        .evidence(evidence)
        .recommend("Cuando los informes sean limpios, cambia a p=quarantine o p=reject.")
        .references(&refs),
        _ => CheckResult::new(
            id,
            CATEGORY,
            title,
            CheckStatus::Warning,
            "El registro DMARC no contiene una política p= reconocida.",
        )
        .severity(RiskLevel::Medium)
        .confirmed()
        .evidence(evidence)
        .recommend("Define p=none, quarantine o reject en el registro DMARC.")
        .references(&refs),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(txt: Vec<&str>, dmarc: Vec<&str>) -> DnsReport {
        DnsReport {
            addresses: vec!["93.184.216.34".parse().expect("ip")],
            caa: Some(Vec::new()),
            txt: Some(txt.into_iter().map(str::to_string).collect()),
            dmarc: Some(dmarc.into_iter().map(str::to_string).collect()),
            mx: Some(Vec::new()),
        }
    }

    fn find<'a>(checks: &'a [CheckResult], id: &str) -> &'a CheckResult {
        checks
            .iter()
            .find(|c| c.id == id)
            .expect("comprobación presente")
    }

    #[test]
    fn spf_qualifiers_are_graded() {
        let strict = evaluate(&report(vec!["v=spf1 include:mail.example -all"], vec![]));
        assert_eq!(find(&strict, "dns_spf").status, CheckStatus::Pass);
        let open = evaluate(&report(vec!["v=spf1 +all"], vec![]));
        assert_eq!(find(&open, "dns_spf").status, CheckStatus::Fail);
        assert_eq!(find(&open, "dns_spf").severity, Some(RiskLevel::High));
        let missing = evaluate(&report(vec!["google-site-verification=abc"], vec![]));
        assert_eq!(find(&missing, "dns_spf").status, CheckStatus::Warning);
    }

    #[test]
    fn dmarc_policy_is_graded() {
        let enforced = evaluate(&report(
            vec![],
            vec!["v=DMARC1; p=reject; rua=mailto:x@example.com"],
        ));
        assert_eq!(find(&enforced, "dns_dmarc").status, CheckStatus::Pass);
        let monitoring = evaluate(&report(vec![], vec!["v=DMARC1; p=none"]));
        assert_eq!(find(&monitoring, "dns_dmarc").status, CheckStatus::Warning);
        let absent = evaluate(&report(vec![], vec![]));
        assert_eq!(find(&absent, "dns_dmarc").severity, Some(RiskLevel::Medium));
    }

    #[test]
    fn failed_queries_are_errors_not_passes() {
        let failed = DnsReport {
            addresses: vec![],
            caa: None,
            txt: None,
            dmarc: None,
            mx: None,
        };
        let checks = evaluate(&failed);
        assert_eq!(find(&checks, "dns_caa").status, CheckStatus::Error);
        assert_eq!(find(&checks, "dns_spf").status, CheckStatus::Error);
        assert_eq!(find(&checks, "dns_dmarc").status, CheckStatus::Error);
    }
}
