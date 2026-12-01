//! Post-handshake UDP/QUIC behavioral and cross-layer RTT features for encapsulated proxies.
//! Describes observable outer datagram timing and burst patterns, not decrypted payload identity.
use crate::{
    CaptureTime,
    inspect::{Observation, UdpStreamAnalysis, UdpStreamAnalyzer},
};
use std::collections::VecDeque;

pub const FIELDS: &[&str] = &[
    "udp_behavior.quic_initial_seen",
    "udp_behavior.outer_downstream_rtt_us",
    "udp_behavior.outer_rtt_us",
    "udp_behavior.ack_rtt_median_us",
    "udp_behavior.data_rtt_median_us",
    "udp_behavior.ack_before_data_turns",
    "udp_behavior.ack_data_gap_median_us",
    "udp_behavior.sustained_rtt_diff_us",
    "udp_behavior.sustained_rtt_ratio_milli",
    "udp_behavior.nested_handshake_turns",
    "udp_behavior.slow_nested_handshake_turns",
    "udp_behavior.first_nested_delay_rtt_milli",
];

const MAX_DATAGRAMS: usize = 2_048;
const MAX_CORR_PACKETS: usize = 256;
const MAX_HISTORY: usize = 64;
const BURST_WINDOW: usize = 10;
const WINDOW_PAIRS: usize = 3;
const MAX_SHIFT_MS: u64 = 1_000;
const SUSTAINED_PEAK_MIN_MILLI: u64 = 80;

#[derive(Clone, Copy)]
struct SubstBurst {
    reverse: bool,
    total_bytes: usize,
    datagram_count: usize,
    start_time: Option<CaptureTime>,
    end_time: Option<CaptureTime>,
    consumed_nested: bool,
}

impl SubstBurst {
    fn new(reverse: bool, length: usize, time: Option<CaptureTime>) -> Self {
        Self {
            reverse,
            total_bytes: length,
            datagram_count: 1,
            start_time: time,
            end_time: time,
            consumed_nested: false,
        }
    }

    fn push(&mut self, length: usize, time: Option<CaptureTime>) {
        self.total_bytes = self.total_bytes.saturating_add(length);
        self.datagram_count += 1;
        if time.is_some() {
            self.end_time = time;
        }
    }
}

#[derive(Clone, Copy)]
struct PendingTurn {
    client_end_time: Option<CaptureTime>,
    client_bytes: usize,
    first_tiny_server_time: Option<CaptureTime>,
    data_seen: bool,
}

#[derive(Clone, Copy)]
struct TimedData {
    reverse: bool,
    start_us: u64,
    end_us: u64,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum HandshakePhase {
    #[default]
    AwaitClient,
    AwaitServer,
    /// Standard QUIC: wait for first client non-long-header (1-RTT) datagram.
    QuicAwaitShort,
    /// Opaque UDP (e.g. Salamander/Gecko): skip first server flight.
    OpaqueServerFlight,
    /// Opaque UDP: skip client handshake-finish flight after first server flight.
    OpaqueClientFlight,
    PostHandshake,
}

#[derive(Default)]
pub struct UdpBehavior {
    phase: HandshakePhase,
    total_datagrams: usize,
    quic_initial_seen: bool,
    first_client_time: Option<CaptureTime>,
    first_server_time: Option<CaptureTime>,
    opaque_client_flight_start: Option<CaptureTime>,
    outer_downstream_rtt_us: Option<u64>,
    outer_upstream_rtt_us: Option<u64>,
    outer_rtt_us: Option<u64>,
    reported_outer_rtt: bool,
    post_start_time: Option<CaptureTime>,
    pending_turn: Option<PendingTurn>,
    ack_rtts: Vec<u64>,
    data_rtts: Vec<u64>,
    ack_data_gaps: Vec<u64>,
    ack_before_data_turns: usize,
    timed_data: Vec<TimedData>,
    last_corr_pairs: usize,
    diff_history: Vec<u64>,
    ratio_history: Vec<u64>,
    bursts: VecDeque<SubstBurst>,
    nested_handshake_turns: usize,
    slow_nested_handshake_turns: usize,
    first_nested_delay_rtt_milli: Option<u64>,
    finished: bool,
}

fn push_bounded(values: &mut Vec<u64>, value: u64) {
    if values.len() == MAX_HISTORY {
        values.remove(0);
    }
    values.push(value);
}

fn median_u64(values: &[u64]) -> u64 {
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    let middle = sorted.len() / 2;
    if sorted.len().is_multiple_of(2) {
        ((u128::from(sorted[middle - 1]) + u128::from(sorted[middle])) / 2) as u64
    } else {
        sorted[middle]
    }
}

fn is_quic_initial(payload: &[u8]) -> bool {
    let Some(header) = payload.get(..5) else {
        return false;
    };
    let version = u32::from_be_bytes([header[1], header[2], header[3], header[4]]);
    match version {
        1 => header[0] & 0xf0 == 0xc0,
        0x6b33_43cf => header[0] & 0xf0 == 0xd0,
        _ => false,
    }
}

fn is_quic_long_header(payload: &[u8]) -> bool {
    let Some(header) = payload.get(..5) else {
        return false;
    };
    if header[0] & 0x80 == 0 {
        return false;
    }
    let version = u32::from_be_bytes([header[1], header[2], header[3], header[4]]);
    matches!(version, 1 | 0x6b33_43cf)
}

fn obs(field: &'static str, value: impl ToString) -> Observation {
    Observation {
        field,
        value: value.to_string(),
    }
}

impl UdpBehavior {
    fn effective_down_rtt_us(&self) -> u64 {
        let outer = self.outer_downstream_rtt_us.unwrap_or(0);
        if self.ack_rtts.len() >= 3 {
            let ack_med = median_u64(&self.ack_rtts);
            if outer > ack_med.saturating_mul(2) && ack_med >= 1_000 {
                return ack_med;
            }
            return outer.max(ack_med);
        }
        outer
    }

    fn ref_rtt_us(&self) -> u64 {
        let outer = self
            .outer_rtt_us
            .or(self.outer_downstream_rtt_us)
            .unwrap_or(1_000);
        if self.ack_rtts.len() >= 3 {
            let ack_med = median_u64(&self.ack_rtts).max(1_000);
            if outer > ack_med.saturating_mul(3) {
                return ack_med
                    .saturating_add(self.outer_upstream_rtt_us.unwrap_or(0).min(ack_med));
            }
        }
        outer.max(1_000)
    }

    fn burst_gap_us(&self) -> u64 {
        (self.ref_rtt_us().saturating_mul(45) / 100).clamp(3_000, 15_000)
    }

    fn record_upstream_rtt(
        &mut self,
        capture_time: Option<CaptureTime>,
        observations: &mut Vec<Observation>,
    ) {
        if self.outer_upstream_rtt_us.is_some() {
            return;
        }
        if let Some(up) = capture_time
            .zip(self.first_server_time)
            .and_then(|(now, before)| now.elapsed_us_since(before))
        {
            self.outer_upstream_rtt_us = Some(up);
            let total = self.outer_downstream_rtt_us.unwrap_or(0).saturating_add(up);
            self.outer_rtt_us = Some(total);
            if !self.reported_outer_rtt {
                self.reported_outer_rtt = true;
                observations.push(obs("udp_behavior.outer_rtt_us", total));
            }
        }
    }

    fn advance_handshake(
        &mut self,
        payload: &[u8],
        reverse: bool,
        capture_time: Option<CaptureTime>,
        observations: &mut Vec<Observation>,
    ) -> bool {
        match self.phase {
            HandshakePhase::AwaitClient => {
                if reverse {
                    return false;
                }
                self.first_client_time = capture_time;
                self.quic_initial_seen = is_quic_initial(payload);
                observations.push(obs(
                    "udp_behavior.quic_initial_seen",
                    self.quic_initial_seen,
                ));
                self.phase = HandshakePhase::AwaitServer;
                false
            }
            HandshakePhase::AwaitServer => {
                if !reverse {
                    let is_retransmit = is_quic_initial(payload)
                        || capture_time
                            .zip(self.first_client_time)
                            .and_then(|(now, before)| now.elapsed_us_since(before))
                            .is_some_and(|gap| gap >= 50_000);
                    if is_retransmit && capture_time.is_some() {
                        self.first_client_time = capture_time;
                    }
                    return false;
                }
                self.first_server_time = capture_time;
                if let Some(down) = capture_time
                    .zip(self.first_client_time)
                    .and_then(|(now, before)| now.elapsed_us_since(before))
                {
                    self.outer_downstream_rtt_us = Some(down);
                    observations.push(obs("udp_behavior.outer_downstream_rtt_us", down));
                }
                self.phase = if self.quic_initial_seen {
                    HandshakePhase::QuicAwaitShort
                } else {
                    HandshakePhase::OpaqueServerFlight
                };
                false
            }
            HandshakePhase::QuicAwaitShort => {
                if !reverse {
                    self.record_upstream_rtt(capture_time, observations);
                    if !is_quic_long_header(payload) {
                        self.phase = HandshakePhase::PostHandshake;
                        return true;
                    }
                }
                false
            }
            HandshakePhase::OpaqueServerFlight => {
                let hs_gap = self.burst_gap_us();
                if reverse {
                    let within = capture_time
                        .zip(self.first_server_time)
                        .and_then(|(now, before)| now.elapsed_us_since(before))
                        .is_none_or(|gap| gap <= hs_gap);
                    if within {
                        return false;
                    }
                    self.phase = HandshakePhase::PostHandshake;
                    return true;
                }
                self.record_upstream_rtt(capture_time, observations);
                self.opaque_client_flight_start = capture_time;
                self.phase = HandshakePhase::OpaqueClientFlight;
                false
            }
            HandshakePhase::OpaqueClientFlight => {
                let hs_gap = self.burst_gap_us();
                if !reverse {
                    let within = capture_time
                        .zip(self.opaque_client_flight_start)
                        .and_then(|(now, before)| now.elapsed_us_since(before))
                        .is_none_or(|gap| gap <= hs_gap);
                    if within {
                        return false;
                    }
                }
                self.phase = HandshakePhase::PostHandshake;
                true
            }
            HandshakePhase::PostHandshake => true,
        }
    }

    fn update_ack_data_turn(
        &mut self,
        reverse: bool,
        length: usize,
        capture_time: Option<CaptureTime>,
        observations: &mut Vec<Observation>,
    ) {
        let gap_limit = self.burst_gap_us();
        if !reverse {
            if length >= 96 {
                let extend = self.pending_turn.is_some_and(|turn| {
                    turn.first_tiny_server_time.is_none()
                        && !turn.data_seen
                        && match (capture_time, turn.client_end_time) {
                            (Some(now), Some(before)) => now
                                .elapsed_us_since(before)
                                .is_some_and(|gap| gap <= gap_limit),
                            _ => true,
                        }
                });
                if extend {
                    if let Some(turn) = self.pending_turn.as_mut() {
                        turn.client_bytes = turn.client_bytes.saturating_add(length);
                        if capture_time.is_some() {
                            turn.client_end_time = capture_time;
                        }
                    }
                } else {
                    self.pending_turn = Some(PendingTurn {
                        client_end_time: capture_time,
                        client_bytes: length,
                        first_tiny_server_time: None,
                        data_seen: false,
                    });
                }
            } else if length >= 60 {
                // Any smaller substantive client packet (e.g. an 80B HTTP/3 GET) ends the
                // previous request turn so responses from separate requests are never merged.
                self.pending_turn = None;
            }
            return;
        }

        let Some(turn) = self.pending_turn.as_mut() else {
            return;
        };
        if turn.client_bytes < 96 || turn.data_seen {
            return;
        }
        if length <= 95 && turn.first_tiny_server_time.is_none() {
            turn.first_tiny_server_time = capture_time;
            if let Some(rtt) = capture_time
                .zip(turn.client_end_time)
                .and_then(|(now, before)| now.elapsed_us_since(before))
            {
                push_bounded(&mut self.ack_rtts, rtt);
                observations.push(obs(
                    "udp_behavior.ack_rtt_median_us",
                    median_u64(&self.ack_rtts),
                ));
            }
        } else if length >= 115 {
            turn.data_seen = true;
            if let Some(rtt) = capture_time
                .zip(turn.client_end_time)
                .and_then(|(now, before)| now.elapsed_us_since(before))
            {
                push_bounded(&mut self.data_rtts, rtt);
                observations.push(obs(
                    "udp_behavior.data_rtt_median_us",
                    median_u64(&self.data_rtts),
                ));
            }
            if let Some(gap) = capture_time
                .zip(turn.first_tiny_server_time)
                .and_then(|(now, before)| now.elapsed_us_since(before))
            {
                let min_gap = (self.effective_down_rtt_us() / 2).clamp(8_000, 20_000);
                if gap >= min_gap {
                    self.ack_before_data_turns += 1;
                    push_bounded(&mut self.ack_data_gaps, gap);
                    observations.push(obs(
                        "udp_behavior.ack_before_data_turns",
                        self.ack_before_data_turns,
                    ));
                    observations.push(obs(
                        "udp_behavior.ack_data_gap_median_us",
                        median_u64(&self.ack_data_gaps),
                    ));
                }
            }
        }
    }

    fn update_correlation(
        &mut self,
        reverse: bool,
        length: usize,
        capture_time: Option<CaptureTime>,
        observations: &mut Vec<Observation>,
    ) {
        let min_len = if reverse { 96 } else { 64 };
        if length < min_len || self.timed_data.len() >= MAX_CORR_PACKETS {
            return;
        }
        let Some(time) = capture_time else {
            return;
        };
        let elapsed_us = if let Some(start) = self.post_start_time {
            let Some(elapsed) = time.elapsed_us_since(start).filter(|elapsed| {
                self.timed_data
                    .last()
                    .is_none_or(|last| *elapsed >= last.end_us)
            }) else {
                self.post_start_time = Some(time);
                self.timed_data.clear();
                self.last_corr_pairs = 0;
                return;
            };
            elapsed
        } else {
            self.post_start_time = Some(time);
            0
        };
        let gap_limit = self.burst_gap_us();
        if let Some(last) = self.timed_data.last_mut()
            && last.reverse == reverse
            && elapsed_us.saturating_sub(last.end_us) <= gap_limit
        {
            last.end_us = elapsed_us;
            return;
        }
        self.timed_data.push(TimedData {
            reverse,
            start_us: elapsed_us,
            end_us: elapsed_us,
        });
        if !reverse {
            return;
        }

        let transport_base = self.effective_down_rtt_us();
        if transport_base < 1_000 {
            return;
        }

        let mut pair_starts = Vec::new();
        for index in 1..self.timed_data.len() {
            if self.timed_data[index].reverse && !self.timed_data[index - 1].reverse {
                let mut start = index - 1;
                while start > 0 && !self.timed_data[start - 1].reverse {
                    start -= 1;
                }
                pair_starts.push(start);
            }
        }
        if pair_starts.len() < WINDOW_PAIRS {
            return;
        }
        let window_start = pair_starts[pair_starts.len() - WINDOW_PAIRS];
        let window = &self.timed_data[window_start..];
        let outgoing = window
            .iter()
            .filter(|packet| !packet.reverse)
            .map(|packet| packet.start_us)
            .collect::<Vec<_>>();
        let incoming = window
            .iter()
            .filter(|packet| packet.reverse)
            .map(|packet| packet.start_us)
            .collect::<Vec<_>>();
        let Some(max_delay) = incoming
            .last()
            .and_then(|last| outgoing.first().and_then(|first| last.checked_sub(*first)))
        else {
            return;
        };
        let min_shift_ms = transport_base.div_ceil(1_000).max(1);
        let max_shift_ms = (max_delay / 1_000).min(MAX_SHIFT_MS);
        if min_shift_ms > max_shift_ms {
            return;
        }
        let jitter_us = (transport_base / 4).clamp(3_000, 20_000) as f64;
        let mut best_shift_ms = min_shift_ms;
        let mut best_score = -1.0;
        for shift_ms in min_shift_ms..=max_shift_ms {
            let shift_us = shift_ms * 1_000;
            let mut score = 0.0;
            for &sent in &outgoing {
                for &received in &incoming {
                    if let Some(delay) = received.checked_sub(sent)
                        && delay > 0
                    {
                        score += (-(delay.abs_diff(shift_us) as f64) / jitter_us).exp();
                    }
                }
            }
            if score > best_score {
                best_score = score;
                best_shift_ms = shift_ms;
            }
        }
        let peak_milli =
            (best_score * 1000.0 / (outgoing.len() * incoming.len()) as f64).round() as u64;
        if peak_milli < SUSTAINED_PEAK_MIN_MILLI {
            return;
        }
        let app_us = best_shift_ms * 1_000;
        let diff_us = app_us.saturating_sub(transport_base);
        let ratio_milli = app_us.saturating_mul(1_000) / transport_base.max(1);
        let completed_pairs = pair_starts.len();
        if completed_pairs == self.last_corr_pairs && !self.diff_history.is_empty() {
            if let Some(last) = self.diff_history.last_mut() {
                *last = diff_us;
            }
            if let Some(last) = self.ratio_history.last_mut() {
                *last = ratio_milli;
            }
        } else {
            self.last_corr_pairs = completed_pairs;
            push_bounded(&mut self.diff_history, diff_us);
            push_bounded(&mut self.ratio_history, ratio_milli);
        }
        observations.push(obs(
            "udp_behavior.sustained_rtt_diff_us",
            median_u64(&self.diff_history),
        ));
        observations.push(obs(
            "udp_behavior.sustained_rtt_ratio_milli",
            median_u64(&self.ratio_history),
        ));
    }

    fn push_subst_burst(
        &mut self,
        reverse: bool,
        length: usize,
        capture_time: Option<CaptureTime>,
        observations: &mut Vec<Observation>,
    ) {
        if length < 100 {
            return;
        }
        let gap_limit = self.burst_gap_us();
        let merge = self.bursts.back().is_some_and(|last| {
            if last.reverse != reverse {
                return false;
            }
            match (capture_time, last.end_time) {
                (Some(now), Some(before)) => now
                    .elapsed_us_since(before)
                    .is_some_and(|gap| gap <= gap_limit),
                _ => true,
            }
        });
        let started_new_server_burst;
        if merge {
            if let Some(last) = self.bursts.back_mut() {
                last.push(length, capture_time);
            }
            started_new_server_burst = false;
        } else {
            if self.bursts.len() == BURST_WINDOW {
                self.bursts.pop_front();
            }
            self.bursts
                .push_back(SubstBurst::new(reverse, length, capture_time));
            started_new_server_burst = reverse;
        }

        if started_new_server_burst {
            self.check_nested_handshake_turn(observations);
        }
    }

    fn check_nested_handshake_turn(&mut self, observations: &mut Vec<Observation>) {
        let len = self.bursts.len();
        if len < 4 {
            return;
        }
        let post_idx = len - 2;
        let cert_idx = len - 3;
        let c_post = self.bursts[post_idx];
        let s_cert = self.bursts[cert_idx];
        if c_post.reverse
            || c_post.total_bytes < 100
            || !s_cert.reverse
            || s_cert.consumed_nested
            || !(1220..=5800).contains(&s_cert.total_bytes)
            || s_cert.datagram_count > 6
        {
            return;
        }
        // Locate preceding ClientHello-like burst, skipping at most one small server burst
        // (<= 450B, such as outer QUIC NewSessionTicket or Hysteria2 auth response).
        let c_pre = if !self.bursts[cert_idx - 1].reverse {
            Some(self.bursts[cert_idx - 1])
        } else if cert_idx >= 2
            && self.bursts[cert_idx - 1].reverse
            && self.bursts[cert_idx - 1].total_bytes <= 450
            && !self.bursts[cert_idx - 2].reverse
        {
            Some(self.bursts[cert_idx - 2])
        } else {
            None
        };
        let Some(c_pre) = c_pre else {
            return;
        };
        if !(220..=4800).contains(&c_pre.total_bytes) {
            return;
        }

        let ref_rtt = self.ref_rtt_us();
        let down_rtt = self.effective_down_rtt_us();
        let max_react_us = (ref_rtt.saturating_mul(18) / 10)
            .saturating_add(15_000)
            .max(25_000);
        let min_server_delay_us = down_rtt.saturating_mul(4) / 10;

        let mut ratio_milli = None;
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
            ratio_milli = Some(delay.saturating_mul(1_000) / ref_rtt.max(1));
        }

        self.bursts[cert_idx].consumed_nested = true;
        self.nested_handshake_turns += 1;
        observations.push(obs(
            "udp_behavior.nested_handshake_turns",
            self.nested_handshake_turns,
        ));
        if let Some(ratio) = ratio_milli {
            if self.first_nested_delay_rtt_milli.is_none() {
                self.first_nested_delay_rtt_milli = Some(ratio);
                observations.push(obs("udp_behavior.first_nested_delay_rtt_milli", ratio));
            }
            if ratio >= 2_200 {
                self.slow_nested_handshake_turns += 1;
                observations.push(obs(
                    "udp_behavior.slow_nested_handshake_turns",
                    self.slow_nested_handshake_turns,
                ));
            }
        }
    }
}

impl UdpStreamAnalyzer for UdpBehavior {
    fn feed(&mut self, payload: &[u8], reverse: bool) -> UdpStreamAnalysis {
        self.feed_timed(payload, reverse, None)
    }

    fn feed_timed(
        &mut self,
        payload: &[u8],
        reverse: bool,
        capture_time: Option<CaptureTime>,
    ) -> UdpStreamAnalysis {
        if self.finished {
            return UdpStreamAnalysis::Finished;
        }
        self.total_datagrams += 1;
        let mut observations = Vec::new();
        if self.advance_handshake(payload, reverse, capture_time, &mut observations)
            && !(self.quic_initial_seen && is_quic_long_header(payload))
        {
            self.update_ack_data_turn(reverse, payload.len(), capture_time, &mut observations);
            self.update_correlation(reverse, payload.len(), capture_time, &mut observations);
            self.push_subst_burst(reverse, payload.len(), capture_time, &mut observations);
        }
        if self.total_datagrams == MAX_DATAGRAMS {
            self.finished = true;
        }
        if observations.is_empty() {
            if self.finished {
                UdpStreamAnalysis::Finished
            } else {
                UdpStreamAnalysis::Pending
            }
        } else if self.finished {
            UdpStreamAnalysis::FinalObservations(observations)
        } else {
            UdpStreamAnalysis::Observations(observations)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, SystemTime};

    fn at(us: u64) -> Option<CaptureTime> {
        Some(CaptureTime::Kernel(
            SystemTime::UNIX_EPOCH + Duration::from_micros(us),
        ))
    }

    fn quic_initial(len: usize) -> Vec<u8> {
        let mut buf = vec![0u8; len];
        buf[0] = 0xc3;
        buf[1..5].copy_from_slice(&1u32.to_be_bytes());
        buf
    }

    fn quic_short(len: usize) -> Vec<u8> {
        let mut buf = vec![0u8; len];
        buf[0] = 0x43;
        buf
    }

    fn opaque(len: usize) -> Vec<u8> {
        vec![0x95; len]
    }

    fn feed_all(analyzer: &mut UdpBehavior, events: &[(bool, Vec<u8>, u64)]) -> Vec<Observation> {
        let mut out = Vec::new();
        for (rev, payload, us) in events {
            match analyzer.feed_timed(payload, *rev, at(*us)) {
                UdpStreamAnalysis::Observations(v) | UdpStreamAnalysis::FinalObservations(v) => {
                    out.extend(v);
                }
                UdpStreamAnalysis::Pending | UdpStreamAnalysis::Finished => {}
                _ => panic!("unexpected udp analysis"),
            }
        }
        out
    }

    fn value<'a>(observations: &'a [Observation], field: &str) -> Option<&'a str> {
        observations
            .iter()
            .rev()
            .find(|item| item.field == field)
            .map(|item| item.value.as_str())
    }

    #[test]
    fn detects_quic_proxy_ack_data_gap_and_nested_tls_turns_with_ticket() {
        let mut analyzer = UdpBehavior::default();
        let events = vec![
            // Outer QUIC handshake (down RTT = 12ms, up RTT = 8ms, outer RTT = 20ms)
            (false, quic_initial(1250), 0),
            (true, quic_initial(1280), 12_000),
            (false, quic_short(1280), 20_000),
            (false, quic_short(320), 20_500),
            // Outer QUIC NewSessionTicket (<= 450B) + standalone ACK
            (true, quic_short(29), 31_000),
            (true, quic_short(308), 31_500),
            // Inner ServerHello + Cert arrives 80ms later (proxied RTT)
            (true, quic_short(1366), 100_000),
            (true, quic_short(1280), 100_400),
            // Inner Client Finished + H2 request arrives 9ms later
            (false, quic_short(140), 109_000),
            (false, quic_short(1200), 109_300),
            // Standalone QUIC ACK (~11ms) then proxied HTTP response (~54ms)
            (true, quic_short(28), 120_000),
            (true, quic_short(920), 163_000),
            // Second inner TLS handshake on the same multiplexed QUIC connection
            (false, quic_short(1350), 220_000),
            (false, quic_short(220), 220_400),
            (true, quic_short(27), 231_000),
            (true, quic_short(1366), 275_000),
            (true, quic_short(1280), 275_500),
            (false, quic_short(180), 284_000),
            (true, quic_short(28), 295_000),
            (true, quic_short(1400), 338_000),
        ];
        let obs = feed_all(&mut analyzer, &events);
        assert_eq!(value(&obs, "udp_behavior.quic_initial_seen"), Some("true"));
        assert_eq!(
            value(&obs, "udp_behavior.outer_downstream_rtt_us"),
            Some("12000")
        );
        assert_eq!(value(&obs, "udp_behavior.outer_rtt_us"), Some("20000"));
        assert_eq!(
            value(&obs, "udp_behavior.nested_handshake_turns"),
            Some("2")
        );
        assert_eq!(
            value(&obs, "udp_behavior.slow_nested_handshake_turns"),
            Some("2")
        );
        assert_eq!(value(&obs, "udp_behavior.ack_before_data_turns"), Some("3"));
        assert!(
            value(&obs, "udp_behavior.ack_data_gap_median_us")
                .unwrap()
                .parse::<u64>()
                .unwrap()
                >= 40_000
        );
    }

    #[test]
    fn detects_opaque_salamander_proxy_without_quic_header() {
        let mut analyzer = UdpBehavior::default();
        let events = vec![
            // Opaque Salamander handshake flights (down RTT = 12ms, up RTT = 8ms)
            (false, opaque(1258), 0),
            (false, opaque(1258), 500),
            (true, opaque(1288), 12_000),
            (true, opaque(1288), 12_400),
            (false, opaque(1258), 20_000),
            // Post-handshake proxied inner TLS #1
            (false, opaque(1360), 40_000),
            (false, opaque(310), 40_300),
            (true, opaque(36), 51_000),
            (true, opaque(1374), 95_000),
            (true, opaque(1288), 95_400),
            (false, opaque(190), 104_000),
            (true, opaque(35), 115_000),
            (true, opaque(1410), 158_000),
            // Post-handshake proxied inner TLS #2
            (false, opaque(1360), 210_000),
            (true, opaque(36), 221_000),
            (true, opaque(1374), 266_000),
            (true, opaque(1288), 266_400),
            (false, opaque(185), 275_000),
            (true, opaque(35), 286_000),
            (true, opaque(1410), 329_000),
        ];
        let obs = feed_all(&mut analyzer, &events);
        assert_eq!(value(&obs, "udp_behavior.quic_initial_seen"), Some("false"));
        assert_eq!(
            value(&obs, "udp_behavior.nested_handshake_turns"),
            Some("2")
        );
        assert!(
            value(&obs, "udp_behavior.ack_before_data_turns")
                .unwrap()
                .parse::<usize>()
                .unwrap()
                >= 3
        );
    }

    #[test]
    fn direct_http3_and_random_udp_do_not_trigger_nested_or_ack_gap() {
        let mut h3 = UdpBehavior::default();
        let h3_events = vec![
            (false, quic_initial(1200), 0),
            (true, quic_initial(1280), 12_000),
            (false, quic_short(1200), 20_000),
            // Large POST /login -> immediate 302 redirect (92B) -> small 81B GET -> 3KB page -> 30B ACK
            (true, quic_short(296), 31_000),
            (true, quic_short(92), 32_000),
            (false, quic_short(81), 38_000),
            (true, quic_short(1280), 49_000),
            (true, quic_short(1280), 49_300),
            (false, quic_short(32), 54_000),
            (false, quic_short(81), 55_000),
            (true, quic_short(1280), 67_000),
        ];
        let h3_obs = feed_all(&mut h3, &h3_events);
        assert_eq!(value(&h3_obs, "udp_behavior.nested_handshake_turns"), None);
        assert_eq!(value(&h3_obs, "udp_behavior.ack_before_data_turns"), None);

        // Random high-entropy non-QUIC UDP with mixed sizes (max 1100B, separate turns)
        let mut rand_udp = UdpBehavior::default();
        let mut rand_events = Vec::new();
        let mut t = 0u64;
        for (c_sz, s_sz) in [(260, 72), (80, 1100), (480, 320), (140, 1100), (960, 640)] {
            rand_events.push((false, opaque(c_sz), t));
            rand_events.push((true, opaque(s_sz), t + 12_000));
            t += 50_000;
        }
        let rand_obs = feed_all(&mut rand_udp, &rand_events);
        assert_eq!(
            value(&rand_obs, "udp_behavior.nested_handshake_turns"),
            None
        );
        assert_eq!(value(&rand_obs, "udp_behavior.ack_before_data_turns"), None);
    }

    #[test]
    fn recovers_from_quic_initial_retransmit_and_handshake_pto_outlier() {
        let mut analyzer = UdpBehavior::default();
        let mut quic_handshake = vec![0u8; 1280];
        quic_handshake[0] = 0xe4;
        quic_handshake[1..5].copy_from_slice(&1u32.to_be_bytes());
        let events = vec![
            // Client Initial #1 dropped; PTO retransmits at 200ms and 600ms
            (false, quic_initial(1280), 0),
            (false, quic_initial(1280), 200_000),
            (false, quic_initial(1280), 600_000),
            // Server Initial arrives 450ms after Initial #3 (server-side burst loss PTO outlier!)
            (true, quic_initial(1280), 1_050_000),
            (false, quic_short(320), 1_070_000),
            // Late retransmitted outer QUIC Handshake Long Header must be ignored post-handshake
            (true, quic_handshake, 1_090_000),
            // Post-handshake traffic with true ~25ms ack RTT and ~65ms proxied data RTT
            (true, quic_short(29), 1_095_000),
            (true, quic_short(1366), 1_140_000),
            (true, quic_short(1280), 1_140_400),
            (false, quic_short(210), 1_152_000),
            (true, quic_short(31), 1_177_000),
            (true, quic_short(960), 1_218_000),
            // Third turn populates >= 3 ack_rtts (~25ms), overriding the 450ms handshake outlier
            (false, quic_short(310), 1_260_000),
            (true, quic_short(30), 1_285_000),
            (true, quic_short(1366), 1_332_000),
            (true, quic_short(1280), 1_332_500),
            (false, quic_short(220), 1_344_000),
            (true, quic_short(29), 1_369_000),
            (true, quic_short(1020), 1_412_000),
            // Fourth turn after recovery should cleanly record both nested turn and ack_before_data
            (false, quic_short(340), 1_460_000),
            (true, quic_short(28), 1_485_000),
            (true, quic_short(1366), 1_534_000),
            (true, quic_short(1280), 1_534_400),
            (false, quic_short(210), 1_546_000),
            (true, quic_short(31), 1_571_000),
            (true, quic_short(980), 1_615_000),
        ];
        let obs = feed_all(&mut analyzer, &events);
        assert_eq!(
            value(&obs, "udp_behavior.outer_downstream_rtt_us"),
            Some("450000")
        );
        assert!(
            value(&obs, "udp_behavior.nested_handshake_turns")
                .unwrap()
                .parse::<usize>()
                .unwrap()
                >= 2
        );
        assert!(
            value(&obs, "udp_behavior.ack_before_data_turns")
                .unwrap()
                .parse::<usize>()
                .unwrap()
                >= 2
        );
    }

    #[test]
    fn detects_small_packet_udp_relay_with_quic_delayed_ack() {
        let mut analyzer = UdpBehavior::default();
        let mut events = vec![
            // Outer QUIC handshake (down RTT = 6ms, up RTT = 6ms)
            (false, quic_initial(1280), 0),
            (true, quic_initial(1280), 6_000),
            (false, quic_short(75), 12_000),
            (true, quic_short(308), 18_000),
        ];
        // Six small non-TLS DNS-like UDP-relay turns (110B query -> 28B delayed ACK at +29ms -> 150B reply at +48ms)
        let mut t = 60_000u64;
        for _ in 0..6 {
            events.push((false, quic_short(110), t));
            events.push((true, quic_short(28), t + 29_000));
            events.push((true, quic_short(150), t + 48_000));
            t += 120_000;
        }
        let obs = feed_all(&mut analyzer, &events);
        assert_eq!(value(&obs, "udp_behavior.nested_handshake_turns"), None);
        assert!(
            value(&obs, "udp_behavior.ack_before_data_turns")
                .unwrap()
                .parse::<usize>()
                .unwrap()
                >= 5
        );
        assert!(
            value(&obs, "udp_behavior.ack_data_gap_median_us")
                .unwrap()
                .parse::<u64>()
                .unwrap()
                >= 15_000
        );
        assert!(
            value(&obs, "udp_behavior.sustained_rtt_diff_us")
                .unwrap()
                .parse::<u64>()
                .unwrap()
                >= 12_000
        );
        assert!(
            value(&obs, "udp_behavior.sustained_rtt_ratio_milli")
                .unwrap()
                .parse::<u64>()
                .unwrap()
                >= 1_400
        );
    }

    #[test]
    fn detects_migrated_midstream_1rtt_proxy_without_initial() {
        let mut analyzer = UdpBehavior::default();
        // Migrated 5-tuple starts directly with 1-RTT Short Header packets (no QUIC Initial)
        let events = vec![
            (false, quic_short(59), 0),
            (true, quic_short(32), 6_000),
            (false, quic_short(29), 18_000),
            (true, quic_short(26), 24_000),
            // Inner TLS session #1 on migrated path
            (false, quic_short(119), 50_000),
            (false, quic_short(1439), 50_300),
            (true, quic_short(27), 56_000),
            (true, quic_short(1441), 102_000),
            (true, quic_short(1055), 102_300),
            (false, quic_short(182), 112_000),
            (true, quic_short(27), 118_000),
            (true, quic_short(1441), 162_000),
            // Inner TLS session #2 on migrated path
            (false, quic_short(1350), 220_000),
            (true, quic_short(28), 226_000),
            (true, quic_short(1441), 274_000),
            (true, quic_short(1120), 274_400),
            (false, quic_short(190), 284_000),
            (true, quic_short(27), 290_000),
            (true, quic_short(1280), 336_000),
        ];
        let obs = feed_all(&mut analyzer, &events);
        assert_eq!(value(&obs, "udp_behavior.quic_initial_seen"), Some("false"));
        assert!(
            value(&obs, "udp_behavior.nested_handshake_turns")
                .unwrap()
                .parse::<usize>()
                .unwrap()
                >= 2
        );
        assert!(
            value(&obs, "udp_behavior.ack_before_data_turns")
                .unwrap()
                .parse::<usize>()
                .unwrap()
                >= 3
        );
        assert!(
            value(&obs, "udp_behavior.sustained_rtt_diff_us")
                .unwrap()
                .parse::<u64>()
                .unwrap()
                >= 15_000
        );
    }

    #[test]
    fn transoceanic_direct_h3_keepalive_does_not_alias_to_2x_rtt() {
        let mut analyzer = UdpBehavior::default();
        // Transoceanic 150ms downstream RTT direct HTTP/3 keepalive with alternating
        // 1-packet and 5-packet responses spaced every 165ms (must stay ~1x RTT, not alias to 2x).
        let mut events = vec![
            (false, quic_initial(1200), 0),
            (true, quic_initial(1280), 150_000),
            (false, quic_short(893), 172_000),
            (true, quic_short(1280), 324_000),
            (true, quic_short(1280), 324_500),
            (true, quic_short(512), 325_000),
        ];
        let mut t = 335_000u64;
        for turn in 0..6 {
            // Mix 78B HTTP/3 GETs (between 64B and 95B) with larger POSTs to verify GETs are
            // included in correlation and do not create phantom 2x-RTT response aliasing.
            let req_len = if turn % 3 == 0 { 1_020 } else { 78 };
            events.push((false, quic_short(req_len), t));
            if turn % 2 == 0 {
                events.push((true, quic_short(320), t + 150_000));
            } else {
                for k in 0..5 {
                    events.push((true, quic_short(1280), t + 150_000 + k * 400));
                }
            }
            t += 165_000;
        }
        let obs = feed_all(&mut analyzer, &events);
        if let Some(ratio) = value(&obs, "udp_behavior.sustained_rtt_ratio_milli") {
            assert!(
                ratio.parse::<u64>().unwrap() < 1_300,
                "direct transoceanic HTTP/3 aliased to ratio={ratio}"
            );
        }
    }

    #[test]
    fn transoceanic_proxy_ack_gap_works_when_proxy_rtt_exceeds_target_rtt() {
        let mut analyzer = UdpBehavior::default();
        // Transoceanic RTT_cp = 150ms (down = 140ms), proxy->target RTT_pt = 40ms (< down/2 = 70ms).
        let mut events = vec![
            (false, quic_initial(1280), 0),
            (true, quic_initial(1280), 140_000),
            (false, quic_short(480), 155_000),
            (true, quic_short(308), 295_000),
        ];
        let mut t = 350_000u64;
        for _ in 0..5 {
            events.push((false, quic_short(320), t));
            events.push((true, quic_short(28), t + 140_000));
            events.push((true, quic_short(720), t + 180_000));
            t += 240_000;
        }
        let obs = feed_all(&mut analyzer, &events);
        assert!(
            value(&obs, "udp_behavior.ack_before_data_turns")
                .unwrap()
                .parse::<usize>()
                .unwrap()
                >= 4
        );
        assert!(
            value(&obs, "udp_behavior.ack_data_gap_median_us")
                .unwrap()
                .parse::<u64>()
                .unwrap()
                >= 35_000
        );
        assert!(
            value(&obs, "udp_behavior.sustained_rtt_diff_us")
                .unwrap()
                .parse::<u64>()
                .unwrap()
                >= 30_000
        );
    }
}
