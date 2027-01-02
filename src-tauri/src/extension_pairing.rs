use crate::model::{ExtensionStatusSummary, PendingExtensionPairingPrompt};
use parking_lot::Mutex;
use rand::Rng;
use std::collections::HashMap;
use std::time::{Duration, Instant};
use uuid::Uuid;

const TICKET_TTL: Duration = Duration::from_secs(90);
const PAIR_REQUEST_TTL: Duration = Duration::from_secs(120);
const ONLINE_WINDOW: Duration = Duration::from_secs(90);
const MAX_PENDING_REQUESTS: usize = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PairDecision {
    Pending,
    Approved,
    Rejected,
}

#[derive(Debug, Clone)]
struct PairRequestRecord {
    browser: String,
    confirm_code: String,
    poll_secret: String,
    created_at: Instant,
    decision: PairDecision,
}

#[derive(Debug, Clone)]
struct TicketRecord {
    expires_at: Instant,
}

#[derive(Default)]
struct InnerState {
    ever_connected: bool,
    seen_browsers: HashMap<String, Instant>,
    tickets: HashMap<String, TicketRecord>,
    pair_requests: HashMap<String, PairRequestRecord>,
}

impl InnerState {
    fn prune(&mut self) {
        let now = Instant::now();
        self.tickets.retain(|_, v| now < v.expires_at);
        self.pair_requests
            .retain(|_, v| v.created_at.elapsed() < PAIR_REQUEST_TTL);
    }
}

#[derive(Default)]
pub(crate) struct ExtensionPairingState {
    inner: Mutex<InnerState>,
}

pub(crate) enum PollResult {
    Pending,
    Approved,
    Rejected,
    Expired,
}

fn sanitize_browser_label(raw: &str, origin: &str) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    let label = match trimmed.as_str() {
        "firefox" | "firefox-amo" => "Firefox",
        "edge" | "edge-mv3" => "Microsoft Edge",
        "chrome" | "chrome-mv3" => "Google Chrome",
        _ => {
            if origin.starts_with("moz-extension://") {
                "Firefox"
            } else {
                "Chrome / Edge"
            }
        }
    };
    label.to_owned()
}

impl ExtensionPairingState {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn seed_ever_connected(&self, connected: bool) {
        if connected {
            self.inner.lock().ever_connected = true;
        }
    }

    pub(crate) fn record_heartbeat(&self, client_header: &str, origin: &str) -> Option<String> {
        if !origin.starts_with("chrome-extension://")
            && !origin.starts_with("moz-extension://")
            && client_header.trim().is_empty()
        {
            return None;
        }
        let label = sanitize_browser_label(client_header, origin);
        let mut inner = self.inner.lock();
        inner.ever_connected = true;
        inner.seen_browsers.insert(label.clone(), Instant::now());
        Some(label)
    }

    pub(crate) fn summary(&self) -> ExtensionStatusSummary {
        let inner = self.inner.lock();
        let mut online_list: Vec<String> = inner
            .seen_browsers
            .iter()
            .filter(|(_, ts)| ts.elapsed() < ONLINE_WINDOW)
            .map(|(name, _)| name.clone())
            .collect();
        online_list.sort();
        ExtensionStatusSummary {
            ever_connected: inner.ever_connected,
            online: !online_list.is_empty(),
            connected_browsers: online_list,
        }
    }

    pub(crate) fn pending_prompts(&self) -> Vec<PendingExtensionPairingPrompt> {
        let mut inner = self.inner.lock();
        inner.prune();
        let mut out: Vec<PendingExtensionPairingPrompt> = inner
            .pair_requests
            .iter()
            .filter(|(_, r)| r.decision == PairDecision::Pending)
            .map(|(id, r)| PendingExtensionPairingPrompt {
                request_id: id.clone(),
                browser: r.browser.clone(),
                confirm_code: r.confirm_code.clone(),
            })
            .collect();
        out.sort_by(|a, b| a.request_id.cmp(&b.request_id));
        out
    }

    pub(crate) fn create_ticket(&self) -> String {
        self.create_ticket_with_ttl(TICKET_TTL)
    }

    pub(crate) fn create_ticket_with_ttl(&self, ttl: Duration) -> String {
        let ticket = format!(
            "{}{}",
            Uuid::new_v4().simple(),
            Uuid::new_v4().simple()
        );
        let mut inner = self.inner.lock();
        inner.prune();
        inner.tickets.insert(
            ticket.clone(),
            TicketRecord {
                expires_at: Instant::now() + ttl,
            },
        );
        ticket
    }

    pub(crate) fn exchange_ticket(&self, ticket: &str, client_header: &str, origin: &str) -> Option<String> {
        let clean = ticket.trim();
        if clean.is_empty() {
            return None;
        }
        let mut inner = self.inner.lock();
        inner.prune();
        inner.tickets.remove(clean)?;
        let label = sanitize_browser_label(client_header, origin);
        inner.ever_connected = true;
        inner.seen_browsers.insert(label.clone(), Instant::now());
        Some(label)
    }

    pub(crate) fn create_pair_request(
        &self,
        client_header: &str,
        origin: &str,
    ) -> Result<(String, String, String, String), &'static str> {
        let mut inner = self.inner.lock();
        inner.prune();
        let pending_count = inner
            .pair_requests
            .values()
            .filter(|r| r.decision == PairDecision::Pending)
            .count();
        if pending_count >= MAX_PENDING_REQUESTS {
            return Err("too_many_pending_requests");
        }
        let request_id = format!("req_{}", Uuid::new_v4().simple());
        let poll_secret = format!("sec_{}", Uuid::new_v4().simple());
        let code_num: u32 = rand::thread_rng().gen_range(1000..=9999);
        let confirm_code = code_num.to_string();
        let browser = sanitize_browser_label(client_header, origin);
        inner.pair_requests.insert(
            request_id.clone(),
            PairRequestRecord {
                browser: browser.clone(),
                confirm_code: confirm_code.clone(),
                poll_secret: poll_secret.clone(),
                created_at: Instant::now(),
                decision: PairDecision::Pending,
            },
        );
        Ok((request_id, poll_secret, confirm_code, browser))
    }

    pub(crate) fn approve_request(&self, request_id: &str) -> bool {
        let mut inner = self.inner.lock();
        inner.prune();
        if let Some(rec) = inner.pair_requests.get_mut(request_id.trim())
            && rec.decision == PairDecision::Pending
        {
            rec.decision = PairDecision::Approved;
            return true;
        }
        false
    }

    pub(crate) fn reject_request(&self, request_id: &str) -> bool {
        let mut inner = self.inner.lock();
        inner.prune();
        if let Some(rec) = inner.pair_requests.get_mut(request_id.trim())
            && rec.decision == PairDecision::Pending
        {
            rec.decision = PairDecision::Rejected;
            return true;
        }
        false
    }

    pub(crate) fn poll_request(&self, request_id: &str, poll_secret: &str) -> PollResult {
        let mut inner = self.inner.lock();
        inner.prune();
        let Some(rec) = inner.pair_requests.get(request_id.trim()) else {
            return PollResult::Expired;
        };
        if rec.poll_secret != poll_secret.trim() {
            return PollResult::Expired;
        }
        match rec.decision {
            PairDecision::Pending => PollResult::Pending,
            PairDecision::Rejected => {
                inner.pair_requests.remove(request_id.trim());
                PollResult::Rejected
            }
            PairDecision::Approved => {
                let browser = rec.browser.clone();
                inner.pair_requests.remove(request_id.trim());
                inner.ever_connected = true;
                inner.seen_browsers.insert(browser, Instant::now());
                PollResult::Approved
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pair_request_approve_poll_returns_once_and_blocks_replay() {
        let st = ExtensionPairingState::new();
        let (req_id, secret, code, browser) =
            st.create_pair_request("chrome-mv3", "chrome-extension://abc").unwrap();
        assert_eq!(code.len(), 4);
        assert_eq!(browser, "Google Chrome");
        assert!(matches!(st.poll_request(&req_id, &secret), PollResult::Pending));
        assert!(matches!(st.poll_request(&req_id, "wrong_secret"), PollResult::Expired));
        assert_eq!(st.pending_prompts().len(), 1);

        assert!(st.approve_request(&req_id));
        assert!(st.pending_prompts().is_empty());
        assert!(matches!(st.poll_request(&req_id, &secret), PollResult::Approved));
        // Second poll after consumption must NOT hand out the token again
        assert!(matches!(st.poll_request(&req_id, &secret), PollResult::Expired));
        let sum = st.summary();
        assert!(sum.ever_connected);
        assert!(sum.online);
        assert_eq!(sum.connected_browsers, vec!["Google Chrome".to_owned()]);
    }

    #[test]
    fn one_time_ticket_exchange_consumes_ticket() {
        let st = ExtensionPairingState::new();
        let ticket = st.create_ticket();
        assert_eq!(
            st.exchange_ticket(&ticket, "firefox-amo", "moz-extension://xyz").as_deref(),
            Some("Firefox")
        );
        assert!(st.exchange_ticket(&ticket, "firefox-amo", "moz-extension://xyz").is_none());
        let sum = st.summary();
        assert!(sum.online);
        assert!(sum.connected_browsers.contains(&"Firefox".to_owned()));
    }

    #[test]
    fn pending_pair_request_cap_rejects_flooding() {
        let st = ExtensionPairingState::new();
        for _ in 0..MAX_PENDING_REQUESTS {
            assert!(st.create_pair_request("chrome-mv3", "chrome-extension://abc").is_ok());
        }
        assert!(st.create_pair_request("chrome-mv3", "chrome-extension://abc").is_err());
    }
}
