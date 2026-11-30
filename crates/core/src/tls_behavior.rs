//! Observable outer TLS record exchanges that can suggest an encapsulated handshake.
//! This describes a traffic class, not a specific proxy protocol or decrypted payload.
use crate::{
    CaptureTime,
    inspect::{Analysis, BidirectionalStreamAnalyzer, Observation},
};
use std::collections::VecDeque;

pub const FIELDS: &[&str] = &[
    "tls_behavior.outer_tls_rtt_us",
    "tls_behavior.outer_downstream_rtt_us",
    "tls_behavior.initial_upload_bytes",
    "tls_behavior.initial_upload_records",
    "tls_behavior.pre_large_server_bytes",
    "tls_behavior.pre_large_server_tiny_records",
    "tls_behavior.first_large_server_bytes",
    "tls_behavior.first_large_reply_delay_us",
    "tls_behavior.response_to_last_client_us",
    "tls_behavior.first_large_delay_rtt_milli",
    "tls_behavior.client_split_bursts",
    "tls_behavior.max_client_burst_medium_records",
    "tls_behavior.nested_handshake_turns",
    "tls_behavior.control_framed_nested_turns",
    "tls_behavior.short_reply_turns",
    "tls_behavior.short_reply_age_us",
    "tls_behavior.short_reply_ratio_milli",
];

const MAX_RECORD_BYTES: usize = 18_432;
const MAX_BUFFER_BYTES: usize = 65_536;
const MAX_EARLY_EVENTS: usize = 48;
const MAX_APP_RECORDS: usize = 2_048;
const BURST_WINDOW: usize = 10;
const SPLIT_CHECK_BURSTS: usize = 16;
const LEGACY_SERVER_BURST_GAP_US: u64 = 10_000;

#[derive(Default)]
struct RecordReader {
    pending: Vec<u8>,
    started: bool,
}

impl RecordReader {
    fn feed(&mut self, bytes: &[u8]) -> Option<Vec<(u8, usize)>> {
        if self.pending.len().saturating_add(bytes.len()) > MAX_BUFFER_BYTES {
            return None;
        }
        self.pending.extend_from_slice(bytes);
        let mut result = Vec::new();
        let mut consumed = 0;
        while self.pending.len() - consumed >= 5 {
            let header = &self.pending[consumed..];
            let kind = header[0];
            let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
            if !matches!(kind, 20..=23)
                || header[1] != 3
                || header[2] > 4
                || length > MAX_RECORD_BYTES
                || (!self.started && kind != 22)
            {
                return None;
            }
            if header.len() < 5 + length {
                break;
            }
            self.started = true;
            result.push((kind, length));
            consumed += 5 + length;
        }
        self.pending.drain(..consumed);
        Some(result)
    }
}

#[derive(Clone, Copy)]
struct Event {
    reverse: bool,
    length: usize,
    time: Option<CaptureTime>,
}

#[derive(Clone, Copy)]
struct Burst {
    reverse: bool,
    total_bytes: usize,
    record_count: usize,
    medium_record_count: usize,
    tiny_record_count: usize,
    has_tiny_le_48: bool,
    max_record_len: usize,
    start_time: Option<CaptureTime>,
    end_time: Option<CaptureTime>,
    counted_split: bool,
    consumed_nested: bool,
}

impl Burst {
    fn new(reverse: bool, length: usize, time: Option<CaptureTime>) -> Self {
        Self {
            reverse,
            total_bytes: length,
            record_count: 1,
            medium_record_count: usize::from((110..=2000).contains(&length)),
            tiny_record_count: usize::from(length <= 64),
            has_tiny_le_48: length <= 48,
            max_record_len: length,
            start_time: time,
            end_time: time,
            counted_split: false,
            consumed_nested: false,
        }
    }

    fn push(&mut self, length: usize, time: Option<CaptureTime>) {
        self.total_bytes = self.total_bytes.saturating_add(length);
        self.record_count += 1;
        if (110..=2000).contains(&length) {
            self.medium_record_count += 1;
        }
        if length <= 64 {
            self.tiny_record_count += 1;
        }
        if length <= 48 {
            self.has_tiny_le_48 = true;
        }
        if length > self.max_record_len {
            self.max_record_len = length;
        }
        if time.is_some() {
            self.end_time = time;
        }
    }
}

#[derive(Default)]
pub struct TlsBehavior {
    readers: [RecordReader; 2],
    client_hello_time: Option<CaptureTime>,
    server_hello_time: Option<CaptureTime>,
    outer_downstream_rtt_us: Option<u64>,
    outer_upstream_rtt_us: Option<u64>,
    outer_tls_rtt_us: Option<u64>,
    reported_outer_rtt: bool,
    server_app_before_client: bool,
    client_app_seen: bool,
    app_records: usize,
    events: Vec<Event>,
    bursts: VecDeque<Burst>,
    total_bursts: usize,
    client_split_bursts: usize,
    reported_split_bursts: usize,
    max_client_burst_medium_records: usize,
    reported_max_medium_records: usize,
    nested_handshake_turns: usize,
    reported_nested_turns: usize,
    control_framed_nested_turns: usize,
    reported_control_nested_turns: usize,
    reported_initial: bool,
    reported_turns: usize,
    finished: bool,
}

impl TlsBehavior {
    fn ref_rtt_us(&self) -> u64 {
        self.outer_tls_rtt_us
            .or(self.outer_downstream_rtt_us)
            .unwrap_or(1_000)
    }

    fn burst_gap_us(&self) -> u64 {
        (self.ref_rtt_us().saturating_mul(45) / 100).clamp(2_500, 15_000)
    }

    fn record_handshake_timing(
        &mut self,
        kind: u8,
        reverse: bool,
        capture_time: Option<CaptureTime>,
        observations: &mut Vec<Observation>,
    ) {
        let Some(time) = capture_time else {
            return;
        };
        if !reverse && kind == 22 && self.client_hello_time.is_none() {
            self.client_hello_time = Some(time);
        } else if reverse && kind == 22 && self.server_hello_time.is_none() {
            self.server_hello_time = Some(time);
            if let Some(rtt) = self
                .client_hello_time
                .and_then(|start| time.elapsed_us_since(start))
            {
                self.outer_downstream_rtt_us = Some(rtt);
                observations.push(obs("tls_behavior.outer_downstream_rtt_us", rtt));
            }
        } else if !reverse
            && matches!(kind, 20 | 23)
            && self.server_hello_time.is_some()
            && self.outer_upstream_rtt_us.is_none()
            && let Some(up) = self
                .server_hello_time
                .and_then(|sh| time.elapsed_us_since(sh))
        {
            self.outer_upstream_rtt_us = Some(up);
            if let Some(down) = self.outer_downstream_rtt_us {
                let total = down.saturating_add(up);
                self.outer_tls_rtt_us = Some(total);
                if !self.reported_outer_rtt {
                    self.reported_outer_rtt = true;
                    observations.push(obs("tls_behavior.outer_tls_rtt_us", total));
                }
            }
        }
    }

    fn push_burst_record(&mut self, reverse: bool, length: usize, time: Option<CaptureTime>) {
        let gap_limit = self.burst_gap_us();
        let merge = self.bursts.back().is_some_and(|last| {
            if last.reverse != reverse {
                return false;
            }
            match (time, last.end_time) {
                (Some(now), Some(before)) => now
                    .elapsed_us_since(before)
                    .is_some_and(|gap| gap <= gap_limit),
                _ => true,
            }
        });
        let started_new_server_burst;
        if merge {
            if let Some(last) = self.bursts.back_mut() {
                last.push(length, time);
            }
            started_new_server_burst = false;
        } else {
            if self.bursts.len() == BURST_WINDOW {
                self.bursts.pop_front();
            }
            self.bursts.push_back(Burst::new(reverse, length, time));
            self.total_bursts += 1;
            started_new_server_burst = reverse;
        }

        // Track artificial client sub-record splitting across the early bursts.
        if !reverse
            && self.total_bursts <= SPLIT_CHECK_BURSTS
            && let Some(current) = self.bursts.back_mut()
            && current.total_bytes < 14_000
        {
            if current.medium_record_count > self.max_client_burst_medium_records {
                self.max_client_burst_medium_records = current.medium_record_count;
            }
            if current.medium_record_count >= 2 && !current.counted_split {
                current.counted_split = true;
                self.client_split_bursts += 1;
            }
        }

        // When a new server burst begins after a client burst, evaluate whether the
        // completed preceding sequence matches a nested TLS handshake turn.
        if started_new_server_burst {
            self.check_nested_handshake_turn();
        }
    }

    fn check_nested_handshake_turn(&mut self) {
        let len = self.bursts.len();
        if len < 4 {
            return;
        }
        let post_idx = len - 2;
        let cert_idx = len - 3;
        let c_post = self.bursts[post_idx];
        let s_cert = self.bursts[cert_idx];
        if c_post.reverse
            || c_post.total_bytes < 64
            || !s_cert.reverse
            || s_cert.consumed_nested
            || !(1150..=5200).contains(&s_cert.total_bytes)
            || s_cert.record_count > 3
        {
            return;
        }
        // Find the preceding ClientHello-like client burst, allowing at most tiny
        // control server bursts (e.g. cmdSYNACK or H2 SETTINGS <= 128B) in between.
        let mut c_pre_idx = None;
        let mut has_tiny_s_pre = false;
        let search_floor = cert_idx.saturating_sub(3);
        for idx in (search_floor..cert_idx).rev() {
            let candidate = self.bursts[idx];
            if !candidate.reverse {
                if candidate.total_bytes >= 220 {
                    c_pre_idx = Some(idx);
                    break;
                }
            } else if candidate.total_bytes <= 128 {
                has_tiny_s_pre = true;
            } else {
                break;
            }
        }
        let Some(c_pre_idx) = c_pre_idx else {
            return;
        };
        let c_pre = self.bursts[c_pre_idx];
        if !(220..=4800).contains(&c_pre.total_bytes) || c_pre.max_record_len < 110 {
            return;
        }

        let ref_rtt = self.ref_rtt_us();
        let up_rtt = self.outer_upstream_rtt_us.unwrap_or(ref_rtt);
        let down_rtt = self.outer_downstream_rtt_us.unwrap_or(ref_rtt);
        let max_react_us = (up_rtt.max(ref_rtt).saturating_mul(18) / 10)
            .saturating_add(15_000)
            .max(25_000);
        let min_server_delay_us = down_rtt.min(ref_rtt).saturating_mul(4) / 10;

        if let (Some(post_start), Some(cert_end)) = (c_post.start_time, s_cert.end_time) {
            let Some(react) = post_start.elapsed_us_since(cert_end) else {
                return;
            };
            if react > max_react_us {
                return;
            }
        }
        if let (Some(cert_start), Some(pre_end)) = (s_cert.start_time, c_pre.end_time) {
            let Some(delay) = cert_start.elapsed_us_since(pre_end) else {
                return;
            };
            if delay < min_server_delay_us {
                return;
            }
        }

        self.bursts[cert_idx].consumed_nested = true;
        self.nested_handshake_turns += 1;

        let ctrl_floor = c_pre_idx.saturating_sub(2);
        let has_tiny_c_pre = (ctrl_floor..=c_pre_idx)
            .any(|idx| !self.bursts[idx].reverse && self.bursts[idx].has_tiny_le_48);
        let has_tiny_s_before_pre = (ctrl_floor..c_pre_idx)
            .any(|idx| self.bursts[idx].reverse && self.bursts[idx].total_bytes <= 128);
        if has_tiny_c_pre && (has_tiny_s_pre || has_tiny_s_before_pre) {
            self.control_framed_nested_turns += 1;
        }
    }
}

impl BidirectionalStreamAnalyzer for TlsBehavior {
    fn feed(&mut self, bytes: &[u8], reverse: bool) -> Analysis {
        self.feed_timed(bytes, reverse, None)
    }

    fn feed_timed(
        &mut self,
        bytes: &[u8],
        reverse: bool,
        capture_time: Option<CaptureTime>,
    ) -> Analysis {
        if self.finished {
            return Analysis::Finished;
        }
        let Some(records) = self.readers[usize::from(reverse)].feed(bytes) else {
            self.finished = true;
            return Analysis::Finished;
        };
        let mut observations = Vec::new();
        for (kind, length) in records {
            self.record_handshake_timing(kind, reverse, capture_time, &mut observations);
            if kind != 23 {
                continue;
            }
            if reverse && !self.client_app_seen {
                self.server_app_before_client = true;
                continue;
            }
            if !reverse && !self.client_app_seen {
                self.client_app_seen = true;
                // In TLS 1.3, the first short client application record is
                // encrypted Finished; TLS 1.2 has no preceding server app record.
                if self.server_app_before_client && length <= 80 {
                    continue;
                }
            }
            self.app_records += 1;
            if self.events.len() < MAX_EARLY_EVENTS {
                self.events.push(Event {
                    reverse,
                    length,
                    time: capture_time,
                });
            }
            self.push_burst_record(reverse, length, capture_time);
            if self.app_records == MAX_APP_RECORDS {
                self.finished = true;
                break;
            }
        }

        if self.client_split_bursts != self.reported_split_bursts {
            self.reported_split_bursts = self.client_split_bursts;
            observations.push(obs(
                "tls_behavior.client_split_bursts",
                self.client_split_bursts,
            ));
        }
        if self.max_client_burst_medium_records != self.reported_max_medium_records {
            self.reported_max_medium_records = self.max_client_burst_medium_records;
            observations.push(obs(
                "tls_behavior.max_client_burst_medium_records",
                self.max_client_burst_medium_records,
            ));
        }
        if self.nested_handshake_turns != self.reported_nested_turns {
            self.reported_nested_turns = self.nested_handshake_turns;
            observations.push(obs(
                "tls_behavior.nested_handshake_turns",
                self.nested_handshake_turns,
            ));
        }
        if self.control_framed_nested_turns != self.reported_control_nested_turns {
            self.reported_control_nested_turns = self.control_framed_nested_turns;
            observations.push(obs(
                "tls_behavior.control_framed_nested_turns",
                self.control_framed_nested_turns,
            ));
        }

        if let Some(first_large) = self
            .events
            .iter()
            .position(|event| event.reverse && event.length >= 512)
        {
            let initial = &self.events[..first_large];
            let upload_bytes = initial
                .iter()
                .filter(|event| !event.reverse)
                .map(|event| event.length)
                .sum::<usize>();
            let upload_records = initial.iter().filter(|event| !event.reverse).count();
            let pre_large_server_bytes = initial
                .iter()
                .filter(|event| event.reverse)
                .map(|event| event.length)
                .sum::<usize>();
            let pre_large_server_tiny = initial
                .iter()
                .filter(|event| event.reverse && event.length <= 64)
                .count();
            let (turns, last_short_reply) = short_reply_turns(&self.events[first_large..]);
            let reply_time = self.events[first_large].time;
            let response_delay = initial
                .iter()
                .rev()
                .find(|event| !event.reverse)
                .and_then(|event| reply_time.zip(event.time))
                .and_then(|(reply, upload)| reply.elapsed_us_since(upload));
            let short_reply_age = last_short_reply
                .zip(reply_time)
                .and_then(|(last, first)| last.elapsed_us_since(first));
            let mut reported_initial_now = false;
            if !self.reported_initial {
                self.reported_initial = true;
                reported_initial_now = true;
                observations.extend([
                    obs("tls_behavior.initial_upload_bytes", upload_bytes),
                    obs("tls_behavior.initial_upload_records", upload_records),
                    obs(
                        "tls_behavior.pre_large_server_bytes",
                        pre_large_server_bytes,
                    ),
                    obs(
                        "tls_behavior.pre_large_server_tiny_records",
                        pre_large_server_tiny,
                    ),
                    obs(
                        "tls_behavior.first_large_server_bytes",
                        self.events[first_large].length,
                    ),
                ]);
                if let Some(delay) = initial
                    .iter()
                    .find(|event| !event.reverse)
                    .and_then(|event| self.events[first_large].time.zip(event.time))
                    .and_then(|(reply, upload)| reply.elapsed_us_since(upload))
                {
                    observations.push(obs("tls_behavior.first_large_reply_delay_us", delay));
                }
                if let Some(delay) = response_delay {
                    observations.push(obs("tls_behavior.response_to_last_client_us", delay));
                    let rtt_denom = self
                        .outer_tls_rtt_us
                        .or(self.outer_downstream_rtt_us)
                        .filter(|rtt| *rtt > 0);
                    observations.push(obs(
                        "tls_behavior.first_large_delay_rtt_milli",
                        rtt_denom.map_or_else(
                            || "?".to_owned(),
                            |rtt| (delay.saturating_mul(1000) / rtt).to_string(),
                        ),
                    ));
                }
            }
            if turns != self.reported_turns || reported_initial_now {
                self.reported_turns = turns;
                observations.push(obs("tls_behavior.short_reply_turns", turns));
                observations.push(obs(
                    "tls_behavior.short_reply_age_us",
                    if turns == 0 {
                        "0".to_owned()
                    } else {
                        short_reply_age.map_or_else(|| "?".to_owned(), |age| age.to_string())
                    },
                ));
                observations.push(obs(
                    "tls_behavior.short_reply_ratio_milli",
                    if turns == 0 {
                        "0".to_owned()
                    } else {
                        response_delay
                            .filter(|delay| *delay > 0)
                            .zip(short_reply_age)
                            .map_or_else(
                                || "?".to_owned(),
                                |(delay, age)| (age.saturating_mul(1000) / delay).to_string(),
                            )
                    },
                ));
            }
        }

        if observations.is_empty() {
            if self.finished {
                Analysis::Finished
            } else {
                Analysis::Pending
            }
        } else if self.finished {
            Analysis::FinalObservations(observations)
        } else {
            Analysis::Observations(observations)
        }
    }
}

fn obs(field: &'static str, value: impl ToString) -> Observation {
    Observation {
        field,
        value: value.to_string(),
    }
}

/// Count completed small client/server exchanges after the first substantial reply.
/// A small HTTP/2 control record followed by response data belongs to one server burst.
fn short_reply_turns(events: &[Event]) -> (usize, Option<CaptureTime>) {
    let mut offset = 0;
    while offset < events.len() && events[offset].reverse {
        offset += 1;
    }
    let mut turns = 0;
    let mut last_reply_time = None;
    while offset < events.len() {
        let mut client_bytes = 0;
        while offset < events.len() && !events[offset].reverse {
            client_bytes += events[offset].length;
            offset += 1;
        }
        if client_bytes == 0 || client_bytes > 1024 || offset == events.len() {
            break;
        }
        let mut server_bytes = events[offset].length;
        let mut previous_time = events[offset].time;
        offset += 1;
        while offset < events.len() && events[offset].reverse {
            let gap = events[offset]
                .time
                .zip(previous_time)
                .and_then(|(now, before)| now.elapsed_us_since(before));
            if gap.is_some_and(|value| value > LEGACY_SERVER_BURST_GAP_US) {
                break;
            }
            server_bytes += events[offset].length;
            previous_time = events[offset].time;
            offset += 1;
        }
        // A trailing server record is not a completed reply: data may follow it.
        if offset == events.len() || server_bytes > 512 {
            break;
        }
        turns += 1;
        last_reply_time = previous_time;
        while offset < events.len() && events[offset].reverse {
            offset += 1;
        }
    }
    (turns, last_reply_time)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, SystemTime};

    fn record(kind: u8, length: usize) -> Vec<u8> {
        let mut bytes = vec![0; 5 + length];
        bytes[0] = kind;
        bytes[1] = 3;
        bytes[2] = 3;
        bytes[3..5].copy_from_slice(&(length as u16).to_be_bytes());
        bytes
    }

    fn at(us: u64) -> Option<CaptureTime> {
        Some(CaptureTime::Kernel(
            SystemTime::UNIX_EPOCH + Duration::from_micros(us),
        ))
    }

    fn observe(
        analyzer: &mut TlsBehavior,
        reverse: bool,
        length: usize,
        us: u64,
    ) -> Vec<Observation> {
        match analyzer.feed_timed(&record(23, length), reverse, at(us)) {
            Analysis::Observations(values) | Analysis::FinalObservations(values) => values,
            Analysis::Pending | Analysis::Finished => Vec::new(),
            other => panic!("unexpected analysis: {other:?}"),
        }
    }

    fn tls13() -> TlsBehavior {
        let mut analyzer = TlsBehavior::default();
        let hello = record(22, 10);
        assert_eq!(analyzer.feed(&hello[..2], false), Analysis::Pending);
        assert_eq!(analyzer.feed(&hello[2..], false), Analysis::Pending);
        assert_eq!(analyzer.feed(&hello, true), Analysis::Pending);
        assert_eq!(analyzer.feed(&record(23, 815), true), Analysis::Pending);
        assert_eq!(observe(&mut analyzer, false, 53, 100), Vec::new());
        analyzer
    }

    fn timed_tls13(down_rtt_us: u64, up_rtt_us: u64) -> (TlsBehavior, Vec<Observation>) {
        let mut analyzer = TlsBehavior::default();
        let mut obs = Vec::new();
        let hello = record(22, 10);
        analyzer.feed_timed(&hello, false, at(0));
        if let Analysis::Observations(v) = analyzer.feed_timed(&hello, true, at(down_rtt_us)) {
            obs.extend(v);
        }
        analyzer.feed_timed(&record(23, 815), true, at(down_rtt_us + 50));
        if let Analysis::Observations(v) =
            analyzer.feed_timed(&record(23, 53), false, at(down_rtt_us + up_rtt_us))
        {
            obs.extend(v);
        }
        (analyzer, obs)
    }

    fn run(events: &[(bool, usize, u64)]) -> Vec<Observation> {
        let mut analyzer = tls13();
        events
            .iter()
            .flat_map(|&(reverse, length, us)| observe(&mut analyzer, reverse, length, us))
            .collect()
    }

    fn value<'a>(observations: &'a [Observation], field: &str) -> Option<&'a str> {
        observations
            .iter()
            .rev()
            .find(|item| item.field == field)
            .map(|item| item.value.as_str())
    }

    #[test]
    fn reports_extra_small_replies_after_nested_handshake_under_different_padding() {
        for (upload, expected) in [
            (&[81, 280, 492, 599, 536][..], "1988"),
            (&[181, 101, 1510][..], "1792"),
            (&[1203, 385][..], "1588"),
        ] {
            let mut events = Vec::new();
            for (index, length) in upload.iter().enumerate() {
                events.push((false, *length, 200 + index as u64));
            }
            events.extend([
                (true, 2495, 1000),
                (false, 104, 2000),
                (true, 279, 2100),
                (false, 94, 2200),
                (true, 279, 2300),
                (true, 1082, 50_000),
            ]);
            let observations = run(&events);
            assert_eq!(
                value(&observations, "tls_behavior.initial_upload_bytes"),
                Some(expected)
            );
            assert_eq!(
                value(&observations, "tls_behavior.short_reply_turns"),
                Some("2")
            );
            assert!(
                value(&observations, "tls_behavior.short_reply_ratio_milli")
                    .unwrap()
                    .parse::<u64>()
                    .unwrap()
                    > 0
            );
        }
    }

    #[test]
    fn detects_client_sub_record_splitting_and_rtt_normalized_delay() {
        let (mut analyzer, mut obs) = timed_tls13(8_000, 8_000);
        assert_eq!(
            value(&obs, "tls_behavior.outer_downstream_rtt_us"),
            Some("8000")
        );
        assert_eq!(value(&obs, "tls_behavior.outer_tls_rtt_us"), Some("16000"));
        // Padded AnyTLS first flight: 4 medium client records + 2 tiny server ctrl + unpadded cert after 96ms
        for &(rev, len, ts) in &[
            (false, 81, 16_100),
            (false, 280, 16_200),
            (true, 27, 24_200),
            (true, 24, 24_500),
            (false, 492, 25_000),
            (false, 599, 25_050),
            (false, 536, 25_100),
            (true, 2474, 121_100),
            (false, 523, 130_000),
            (true, 135, 175_000),
        ] {
            obs.extend(observe(&mut analyzer, rev, len, ts));
        }
        assert_eq!(
            value(&obs, "tls_behavior.max_client_burst_medium_records"),
            Some("3")
        );
        assert_eq!(value(&obs, "tls_behavior.client_split_bursts"), Some("1"));
        assert_eq!(
            value(&obs, "tls_behavior.first_large_delay_rtt_milli"),
            Some("6000")
        );
        assert_eq!(
            value(&obs, "tls_behavior.nested_handshake_turns"),
            Some("1")
        );
    }

    #[test]
    fn detects_reused_unpadded_nested_handshakes_past_early_window() {
        let (mut analyzer, mut obs) = timed_tls13(8_000, 8_000);
        let mut t = 20_000u64;
        // Burn 60 bulk data records first (past the legacy 48-event limit).
        for _ in 0..30 {
            obs.extend(observe(&mut analyzer, false, 90, t));
            obs.extend(observe(&mut analyzer, true, 12_000, t + 10_000));
            t += 30_000;
        }
        // Now simulate 3 reused unpadded AnyTLS inner TLS handshakes (cmdSYN + cmdSYNACK + ClientHello + Cert + Finished).
        for _ in 0..3 {
            obs.extend(observe(&mut analyzer, false, 24, t));
            obs.extend(observe(&mut analyzer, false, 31, t + 50));
            obs.extend(observe(&mut analyzer, true, 24, t + 10_000));
            obs.extend(observe(&mut analyzer, false, 1523, t + 18_500));
            obs.extend(observe(&mut analyzer, true, 2450, t + 75_000));
            obs.extend(observe(&mut analyzer, false, 180, t + 85_000));
            obs.extend(observe(&mut analyzer, true, 1200, t + 140_000));
            t += 200_000;
        }
        assert_eq!(
            value(&obs, "tls_behavior.nested_handshake_turns"),
            Some("3")
        );
        assert_eq!(
            value(&obs, "tls_behavior.control_framed_nested_turns"),
            Some("3")
        );
    }

    #[test]
    fn direct_http2_window_update_does_not_count_as_nested_handshake() {
        let (mut analyzer, mut obs) = timed_tls13(8_000, 8_000);
        let mut t = 20_000u64;
        for _ in 0..4 {
            // POST 1500B -> 3100B response -> 29B HTTP/2 WINDOW_UPDATE -> silence -> next poll
            obs.extend(observe(&mut analyzer, false, 1500, t));
            obs.extend(observe(&mut analyzer, true, 3100, t + 9_000));
            obs.extend(observe(&mut analyzer, false, 29, t + 18_000));
            t += 80_000;
        }
        assert_eq!(value(&obs, "tls_behavior.nested_handshake_turns"), None);
        assert_eq!(
            value(&obs, "tls_behavior.max_client_burst_medium_records"),
            Some("1")
        );
    }

    #[test]
    fn ordinary_http2_initial_records_and_body_remain_observable() {
        let observations = run(&[
            (false, 87, 200),
            (false, 69, 230),
            (true, 62, 300),
            (true, 39, 310),
            (false, 26, 320),
            (true, 60, 350),
            (true, 4122, 360),
            (false, 43, 400),
            (true, 4122, 420),
            (true, 3098, 430),
            (false, 43, 500),
            (true, 29, 510),
        ]);
        assert_eq!(
            value(&observations, "tls_behavior.initial_upload_bytes"),
            Some("182")
        );
        assert_eq!(
            value(&observations, "tls_behavior.short_reply_turns"),
            Some("0")
        );
    }

    #[test]
    fn http2_login_post_and_small_control_records_are_separate_features() {
        let observations = run(&[
            (false, 87, 200),
            (false, 100, 230),
            (false, 2570, 240),
            (true, 62, 430),
            (true, 26, 600),
            (true, 30, 620),
            (true, 87, 630),
            (false, 26, 660),
            (false, 82, 930),
            (true, 50, 1100),
            (true, 1226, 1200),
            (false, 53, 17_600),
            (true, 30, 18_000),
            (true, 7311, 18_100),
            (true, 26, 18_300),
            (false, 43, 18_400),
            (true, 30, 18_500),
            (true, 4122, 18_600),
        ]);
        assert_eq!(
            value(&observations, "tls_behavior.initial_upload_bytes"),
            Some("2865")
        );
        assert_eq!(
            value(&observations, "tls_behavior.pre_large_server_bytes"),
            Some("255")
        );
    }

    #[test]
    fn delayed_http1_page_bodies_show_why_short_reply_count_is_not_identity() {
        let observations = run(&[
            (false, 1203, 170),
            (false, 2114, 230),
            (true, 156, 350),
            (false, 193, 520),
            (true, 1345, 860),
            (false, 179, 49_760),
            (true, 293, 50_180),
            (true, 4113, 69_200),
            (true, 5947, 69_330),
            (false, 179, 90_370),
            (true, 327, 90_670),
            (true, 4113, 110_000),
        ]);
        assert_eq!(
            value(&observations, "tls_behavior.initial_upload_bytes"),
            Some("3510")
        );
        assert_eq!(
            value(&observations, "tls_behavior.short_reply_turns"),
            Some("2")
        );
        assert!(
            value(&observations, "tls_behavior.short_reply_ratio_milli")
                .unwrap()
                .parse::<u64>()
                .unwrap()
                > 10_000
        );
    }

    #[test]
    fn non_tls_stream_stops_without_observations() {
        let mut analyzer = TlsBehavior::default();
        assert_eq!(
            analyzer.feed(b"GET / HTTP/1.1\r\n", false),
            Analysis::Finished
        );
    }
}
