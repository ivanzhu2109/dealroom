use crate::{DealStage, Severity};
use chrono::{NaiveDate, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiskInput {
    pub deal_stage: DealStage,
    pub last_touchpoint_days_ago: Option<i64>,
    pub decision_maker_sentiment: Option<i32>,
    pub confidence_drop_pct: Option<i32>,
    pub confidence_drop_days_ago: Option<i64>,
    pub expected_close_date: Option<NaiveDate>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiskFlag {
    pub severity: Severity,
    pub reason: String,
}

pub fn evaluate_risk(input: &RiskInput) -> Option<RiskFlag> {
    let mut reasons = Vec::new();

    if input
        .last_touchpoint_days_ago
        .map(|days| days >= 14)
        .unwrap_or(false)
    {
        reasons.push("No logged touchpoint in 14+ days");
    }

    if input
        .decision_maker_sentiment
        .map(|sentiment| sentiment < -2)
        .unwrap_or(false)
    {
        reasons.push("Decision maker sentiment below -2");
    }

    if input
        .confidence_drop_pct
        .zip(input.confidence_drop_days_ago)
        .map(|(drop, days)| drop >= 20 && days <= 7)
        .unwrap_or(false)
    {
        reasons.push("Confidence dropped 20+ points within 7 days");
    }

    if input
        .expected_close_date
        .map(|date| {
            let days_to_close = (date - Utc::now().date_naive()).num_days();
            days_to_close <= 30
                && matches!(input.deal_stage, DealStage::Prospecting | DealStage::Discovery)
        })
        .unwrap_or(false)
    {
        reasons.push("Close date within 30 days while stage is Discovery or earlier");
    }

    if reasons.is_empty() {
        return None;
    }

    let severity = match reasons.len() {
        1 => Severity::Low,
        2 => Severity::Medium,
        3 => Severity::High,
        _ => Severity::Critical,
    };

    Some(RiskFlag {
        severity,
        reason: reasons.join("; "),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    #[test]
    fn flags_stale_deal() {
        let input = RiskInput {
            deal_stage: DealStage::Discovery,
            last_touchpoint_days_ago: Some(21),
            decision_maker_sentiment: Some(0),
            confidence_drop_pct: Some(0),
            confidence_drop_days_ago: Some(1),
            expected_close_date: Some(Utc::now().date_naive() + Duration::days(10)),
        };

        let flag = evaluate_risk(&input).unwrap();
        assert_eq!(flag.severity, Severity::Medium);
    }
}
