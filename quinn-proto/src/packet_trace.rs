//! Optional metadata observer for bounded external diagnostic recorders.
//! Callbacks must not re-enter the connection or change transport behavior.

/// Observes protocol decisions without retaining packet bytes in Quinn.
pub trait Observer: std::fmt::Debug + Send + Sync {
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
