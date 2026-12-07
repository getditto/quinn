//! Optional metadata observer for bounded external diagnostic recorders.
//! Callbacks must not re-enter the connection or change transport behavior.

/// ACK state at one local protocol decision, before counters are reset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AckState {
    /// ACK-eliciting packets received since the previous generated ACK.
    pub ack_eliciting_count: u64,
    /// Immediate feedback is required when the count exceeds this threshold.
    pub ack_eliciting_threshold: u64,
    /// Whether protocol state currently requires an immediate ACK.
    pub immediate_required: bool,
    /// Delay for the largest received packet, as encoded in an ACK (before exponent scaling).
    pub ack_delay_ns: u64,
    /// Time since the first packet that armed the ACK timer, when one exists.
    pub timer_wait_ns: Option<u64>,
}

pub(crate) struct AckContext<'a> {
    pub observer: &'a dyn Observer,
    pub space: u8,
    pub packet_number: u64,
}

/// Observes protocol decisions without retaining packet bytes in Quinn.
pub trait Observer: std::fmt::Debug + Send + Sync {
    /// ACK encoded into an outgoing packet, before encryption/output. This is
    /// generation, not proof of a physical send. Join with `sent` by packet number.
    fn ack_generated(&self, _space: u8, _packet_number: u64, _state: AckState) {}
    /// Inclusive range encoded by the corresponding ACK-generation event.
    fn ack_generated_range(&self, _space: u8, _packet_number: u64, _first: u64, _last: u64) {}
    /// Max ACK delay timer handled, with state before the timeout changes it.
    /// A timer firing is not by itself proof that it delayed application progress.
    fn ack_timer_expired(&self, _space: u8, _state: AckState) {}

    /// Encrypted packet, after protection and before datagram output. Space 0/1/2
    /// means Initial/Handshake/Data. Coalesced datagrams contain multiple packets.
    fn sent(&self, space: u8, number: u64, bytes: &[u8], ack_eliciting: bool);
    /// One range of an authenticated ACK frame after all ranges pass validation.
    /// Includes ranges ACKing packets already removed from the sent-packet map.
    fn ack_range(&self, space: u8, first: u64, last: u64, largest: u64);
    /// Non-probe loss declaration. Flags: packet threshold=1, time threshold=2,
    /// invoked by ACK=4. Both eligibility criteria may hold simultaneously.
    fn lost(&self, space: u8, number: u64, size: u16, flags: u8, largest: u64, age_ns: u64);
    /// Loss-driven congestion callback, with actual window before and after it.
    fn congestion(
        &self,
        space: u8,
        largest_lost: u64,
        count: usize,
        before: u64,
        after: u64,
        persistent: bool,
    );
    /// Heuristic MTU black-hole recovery decision, including repeated decisions.
    fn mtu_recovery(&self, space: u8, before: u16, after: u16);
}
