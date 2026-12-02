//! Network and runtime observability metrics for the async consensus node.
//!
//! This module provides lightweight, atomic counter-based metrics for monitoring
//! the async node runtime and consensus networking layer. Metrics are designed
//! to be low-overhead and suitable for high-throughput consensus paths.
//!
//! # Design (T89)
//!
//! Following the existing `ConsensusSigMetrics` pattern in `qbind-consensus`,
//! we use `AtomicU64` counters with relaxed ordering for performance.
//!
//! # Metrics Categories
//!
//! - **Inbound network**: Messages received from peers (by type)
//! - **Outbound network**: Messages sent to peers (by type)
//! - **Channel health**: Queue drops, backpressure events
//! - **Runtime events**: Ticks, incoming messages, shutdowns processed
//! - **spawn_blocking**: Usage count and latency buckets
//! - **Per-peer metrics (T90.4)**: Inbound/outbound/disconnect counters per peer
//!
//! # Thread Safety
//!
//! All metrics are safe for concurrent access from multiple threads/tasks.
//! Counters use `Ordering::Relaxed` which is acceptable for observability
//! where exact ordering is not required.
//!
//! # Security
//!
//! Metrics intentionally do not expose:
//! - Cryptographic keys or signatures
//! - Message contents or payloads
//! - Suite IDs or validator identities
//!
//! Only aggregate counts, durations, and queue sizes are tracked.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use crate::consensus_net_worker::ConsensusMsgPriority;
use crate::peer::PeerId;
use qbind_consensus::ValidatorId;
use qbind_net::kem_metrics::KemOpMetrics;

// ============================================================================
// NetworkMetrics - Inbound and outbound message tracking
// ============================================================================

/// Metrics for consensus network message flow.
///
/// Tracks inbound and outbound message counts by type, as well as
/// channel-related failures (drops, closures).
///
/// # Priority-Based Metrics (T90.3)
///
/// In addition to aggregate counters, we track metrics by priority:
/// - `consensus_net_outbound_total{kind="...", priority="critical|normal|low"}`
/// - `consensus_net_outbound_dropped_total{priority="normal|low"}` (critical should never drop)
///
/// # Prometheus-style naming
///
/// The getter methods follow Prometheus naming conventions:
/// - `consensus_net_inbound_total{kind="vote"}` → `inbound_vote_total()`
/// - `consensus_net_outbound_total{kind="vote_broadcast"}` → `outbound_vote_broadcast_total()`
/// - `consensus_net_outbound_dropped_total` → `outbound_dropped_total()`
#[derive(Debug, Default)]
pub struct NetworkMetrics {
    // Inbound message counters
    inbound_vote_total: AtomicU64,
    inbound_proposal_total: AtomicU64,
    inbound_other_total: AtomicU64,

    // Outbound message counters (aggregate)
    outbound_vote_send_to_total: AtomicU64,
    outbound_vote_broadcast_total: AtomicU64,
    outbound_proposal_broadcast_total: AtomicU64,

    // Channel failure counters (aggregate)
    outbound_dropped_total: AtomicU64,
    inbound_channel_closed_total: AtomicU64,

    // Outbound queue depth (approximate, set by sender)
    outbound_queue_depth: AtomicU64,

    // ========================================================================
    // Priority-based metrics (T90.3)
    // ========================================================================

    // Outbound by priority - vote_send_to
    outbound_vote_send_to_critical: AtomicU64,
    outbound_vote_send_to_normal: AtomicU64,
    outbound_vote_send_to_low: AtomicU64,

    // Outbound by priority - vote_broadcast
    outbound_vote_broadcast_critical: AtomicU64,
    outbound_vote_broadcast_normal: AtomicU64,
    outbound_vote_broadcast_low: AtomicU64,

    // Outbound by priority - proposal_broadcast
    outbound_proposal_broadcast_critical: AtomicU64,
    outbound_proposal_broadcast_normal: AtomicU64,
    outbound_proposal_broadcast_low: AtomicU64,

    // Drops by priority (critical should never have drops)
    outbound_dropped_critical: AtomicU64,
    outbound_dropped_normal: AtomicU64,
    outbound_dropped_low: AtomicU64,

    // Critical channel metrics
    outbound_critical_total: AtomicU64,
    outbound_critical_worker_total: AtomicU64,

    // Critical backpressure wait time buckets (similar to SpawnBlockingMetrics)
    critical_wait_under_1ms: AtomicU64,
    critical_wait_1ms_to_10ms: AtomicU64,
    critical_wait_10ms_to_100ms: AtomicU64,
    critical_wait_over_100ms: AtomicU64,
}

impl NetworkMetrics {
    /// Create a new metrics instance with all counters at zero.
    pub fn new() -> Self {
        Self::default()
    }

    // ========================================================================
    // Inbound message counters
    // ========================================================================

    /// Get count of inbound vote messages.
    pub fn inbound_vote_total(&self) -> u64 {
        self.inbound_vote_total.load(Ordering::Relaxed)
    }

    /// Get count of inbound proposal messages.
    pub fn inbound_proposal_total(&self) -> u64 {
        self.inbound_proposal_total.load(Ordering::Relaxed)
    }

    /// Get count of other inbound messages.
    pub fn inbound_other_total(&self) -> u64 {
        self.inbound_other_total.load(Ordering::Relaxed)
    }

    /// Increment inbound vote counter.
    pub fn inc_inbound_vote(&self) {
        self.inbound_vote_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Increment inbound proposal counter.
    pub fn inc_inbound_proposal(&self) {
        self.inbound_proposal_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Increment inbound other counter.
    pub fn inc_inbound_other(&self) {
        self.inbound_other_total.fetch_add(1, Ordering::Relaxed);
    }

    // ========================================================================
    // Outbound message counters
    // ========================================================================

    /// Get count of targeted vote sends.
    pub fn outbound_vote_send_to_total(&self) -> u64 {
        self.outbound_vote_send_to_total.load(Ordering::Relaxed)
    }

    /// Get count of vote broadcasts.
    pub fn outbound_vote_broadcast_total(&self) -> u64 {
        self.outbound_vote_broadcast_total.load(Ordering::Relaxed)
    }

    /// Get count of proposal broadcasts.
    pub fn outbound_proposal_broadcast_total(&self) -> u64 {
        self.outbound_proposal_broadcast_total
            .load(Ordering::Relaxed)
    }

    /// Increment targeted vote send counter.
    pub fn inc_outbound_vote_send_to(&self) {
        self.outbound_vote_send_to_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Increment vote broadcast counter.
    pub fn inc_outbound_vote_broadcast(&self) {
        self.outbound_vote_broadcast_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Increment proposal broadcast counter.
    pub fn inc_outbound_proposal_broadcast(&self) {
        self.outbound_proposal_broadcast_total
            .fetch_add(1, Ordering::Relaxed);
    }

    // ========================================================================
    // Channel failure counters
    // ========================================================================

    /// Get count of dropped outbound messages.
    pub fn outbound_dropped_total(&self) -> u64 {
        self.outbound_dropped_total.load(Ordering::Relaxed)
    }

    /// Get count of inbound channel closures.
    pub fn inbound_channel_closed_total(&self) -> u64 {
        self.inbound_channel_closed_total.load(Ordering::Relaxed)
    }

    /// Increment outbound dropped counter.
    pub fn inc_outbound_dropped(&self) {
        self.outbound_dropped_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Increment inbound channel closed counter.
    pub fn inc_inbound_channel_closed(&self) {
        self.inbound_channel_closed_total
            .fetch_add(1, Ordering::Relaxed);
    }

    // ========================================================================
    // Queue depth (gauge-like)
    // ========================================================================

    /// Get approximate outbound queue depth.
    pub fn outbound_queue_depth(&self) -> u64 {
        self.outbound_queue_depth.load(Ordering::Relaxed)
    }

    /// Set the outbound queue depth (approximate).
    pub fn set_outbound_queue_depth(&self, depth: u64) {
        self.outbound_queue_depth.store(depth, Ordering::Relaxed);
    }

    // ========================================================================
    // Priority-based metrics (T90.3)
    // ========================================================================

    /// Increment outbound vote_send_to counter by priority.
    pub fn inc_outbound_vote_send_to_by_priority(&self, priority: ConsensusMsgPriority) {
        match priority {
            ConsensusMsgPriority::Critical => {
                self.outbound_vote_send_to_critical
                    .fetch_add(1, Ordering::Relaxed);
            }
            ConsensusMsgPriority::Normal => {
                self.outbound_vote_send_to_normal
                    .fetch_add(1, Ordering::Relaxed);
            }
            ConsensusMsgPriority::Low => {
                self.outbound_vote_send_to_low
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Increment outbound vote_broadcast counter by priority.
    pub fn inc_outbound_vote_broadcast_by_priority(&self, priority: ConsensusMsgPriority) {
        match priority {
            ConsensusMsgPriority::Critical => {
                self.outbound_vote_broadcast_critical
                    .fetch_add(1, Ordering::Relaxed);
            }
            ConsensusMsgPriority::Normal => {
                self.outbound_vote_broadcast_normal
                    .fetch_add(1, Ordering::Relaxed);
            }
            ConsensusMsgPriority::Low => {
                self.outbound_vote_broadcast_low
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Increment outbound proposal_broadcast counter by priority.
    pub fn inc_outbound_proposal_broadcast_by_priority(&self, priority: ConsensusMsgPriority) {
        match priority {
            ConsensusMsgPriority::Critical => {
                self.outbound_proposal_broadcast_critical
                    .fetch_add(1, Ordering::Relaxed);
            }
            ConsensusMsgPriority::Normal => {
                self.outbound_proposal_broadcast_normal
                    .fetch_add(1, Ordering::Relaxed);
            }
            ConsensusMsgPriority::Low => {
                self.outbound_proposal_broadcast_low
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Increment outbound dropped counter by priority.
    pub fn inc_outbound_dropped_by_priority(&self, priority: ConsensusMsgPriority) {
        // Also increment aggregate counter
        self.outbound_dropped_total.fetch_add(1, Ordering::Relaxed);
        match priority {
            ConsensusMsgPriority::Critical => {
                self.outbound_dropped_critical
                    .fetch_add(1, Ordering::Relaxed);
            }
            ConsensusMsgPriority::Normal => {
                self.outbound_dropped_normal.fetch_add(1, Ordering::Relaxed);
            }
            ConsensusMsgPriority::Low => {
                self.outbound_dropped_low.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Get dropped count by priority.
    pub fn outbound_dropped_by_priority(&self, priority: ConsensusMsgPriority) -> u64 {
        match priority {
            ConsensusMsgPriority::Critical => {
                self.outbound_dropped_critical.load(Ordering::Relaxed)
            }
            ConsensusMsgPriority::Normal => self.outbound_dropped_normal.load(Ordering::Relaxed),
            ConsensusMsgPriority::Low => self.outbound_dropped_low.load(Ordering::Relaxed),
        }
    }

    /// Increment critical channel send total.
    pub fn inc_outbound_critical_total(&self) {
        self.outbound_critical_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Get total critical messages sent to critical channel.
    pub fn outbound_critical_total(&self) -> u64 {
        self.outbound_critical_total.load(Ordering::Relaxed)
    }

    /// Increment critical worker successfully delivered count.
    pub fn inc_outbound_critical_worker_total(&self) {
        self.outbound_critical_worker_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Get total critical messages successfully delivered by worker.
    pub fn outbound_critical_worker_total(&self) -> u64 {
        self.outbound_critical_worker_total.load(Ordering::Relaxed)
    }

    /// Record the time spent waiting for backpressure in the critical worker.
    pub fn record_critical_backpressure_wait(&self, duration: std::time::Duration) {
        let millis = duration.as_millis();
        if millis < 1 {
            self.critical_wait_under_1ms.fetch_add(1, Ordering::Relaxed);
        } else if millis < 10 {
            self.critical_wait_1ms_to_10ms
                .fetch_add(1, Ordering::Relaxed);
        } else if millis < 100 {
            self.critical_wait_10ms_to_100ms
                .fetch_add(1, Ordering::Relaxed);
        } else {
            self.critical_wait_over_100ms
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Get critical wait time bucket counters.
    pub fn critical_wait_buckets(&self) -> (u64, u64, u64, u64) {
        (
            self.critical_wait_under_1ms.load(Ordering::Relaxed),
            self.critical_wait_1ms_to_10ms.load(Ordering::Relaxed),
            self.critical_wait_10ms_to_100ms.load(Ordering::Relaxed),
            self.critical_wait_over_100ms.load(Ordering::Relaxed),
        )
    }

    /// Get outbound counts by priority for vote_send_to.
    pub fn outbound_vote_send_to_by_priority(&self, priority: ConsensusMsgPriority) -> u64 {
        match priority {
            ConsensusMsgPriority::Critical => {
                self.outbound_vote_send_to_critical.load(Ordering::Relaxed)
            }
            ConsensusMsgPriority::Normal => {
                self.outbound_vote_send_to_normal.load(Ordering::Relaxed)
            }
            ConsensusMsgPriority::Low => self.outbound_vote_send_to_low.load(Ordering::Relaxed),
        }
    }

    /// Get outbound counts by priority for vote_broadcast.
    pub fn outbound_vote_broadcast_by_priority(&self, priority: ConsensusMsgPriority) -> u64 {
        match priority {
            ConsensusMsgPriority::Critical => self
                .outbound_vote_broadcast_critical
                .load(Ordering::Relaxed),
            ConsensusMsgPriority::Normal => {
                self.outbound_vote_broadcast_normal.load(Ordering::Relaxed)
            }
            ConsensusMsgPriority::Low => self.outbound_vote_broadcast_low.load(Ordering::Relaxed),
        }
    }

    /// Get outbound counts by priority for proposal_broadcast.
    pub fn outbound_proposal_broadcast_by_priority(&self, priority: ConsensusMsgPriority) -> u64 {
        match priority {
            ConsensusMsgPriority::Critical => self
                .outbound_proposal_broadcast_critical
                .load(Ordering::Relaxed),
            ConsensusMsgPriority::Normal => self
                .outbound_proposal_broadcast_normal
                .load(Ordering::Relaxed),
            ConsensusMsgPriority::Low => {
                self.outbound_proposal_broadcast_low.load(Ordering::Relaxed)
            }
        }
    }
}

// ============================================================================
// PeerNetworkMetrics - Per-peer network metrics (T90.4)
// ============================================================================

/// Maximum number of peers to track individually in metrics.
///
/// Peers beyond this limit are aggregated under a special "overflow" label
/// to prevent unbounded memory growth. This limit ensures O(1) memory usage
/// regardless of the total number of peers seen.
pub const MAX_TRACKED_PEERS: usize = 128;

/// Counters for a single peer.
///
/// This struct contains atomic counters for inbound messages, outbound messages,
/// and disconnection events for a single peer.
#[derive(Debug, Default)]
pub struct PeerCounters {
    /// Inbound vote messages from this peer.
    pub inbound_vote: AtomicU64,
    /// Inbound proposal messages from this peer.
    pub inbound_proposal: AtomicU64,
    /// Inbound other messages from this peer.
    pub inbound_other: AtomicU64,
    /// Outbound vote_send_to messages to this peer (critical priority).
    pub outbound_vote_send_to_critical: AtomicU64,
    /// Outbound vote_send_to messages to this peer (normal priority).
    pub outbound_vote_send_to_normal: AtomicU64,
    /// Outbound vote_send_to messages to this peer (low priority).
    pub outbound_vote_send_to_low: AtomicU64,
    /// Outbound vote_broadcast messages to this peer (critical priority).
    pub outbound_vote_broadcast_critical: AtomicU64,
    /// Outbound vote_broadcast messages to this peer (normal priority).
    pub outbound_vote_broadcast_normal: AtomicU64,
    /// Outbound vote_broadcast messages to this peer (low priority).
    pub outbound_vote_broadcast_low: AtomicU64,
    /// Outbound proposal_broadcast messages to this peer (critical priority).
    pub outbound_proposal_broadcast_critical: AtomicU64,
    /// Outbound proposal_broadcast messages to this peer (normal priority).
    pub outbound_proposal_broadcast_normal: AtomicU64,
    /// Outbound proposal_broadcast messages to this peer (low priority).
    pub outbound_proposal_broadcast_low: AtomicU64,
    /// Disconnection count (EOF).
    pub disconnect_eof: AtomicU64,
    /// Disconnection count (errors).
    pub disconnect_error: AtomicU64,
    /// Disconnection count (shutdown).
    pub disconnect_shutdown: AtomicU64,
    /// Outbound channel drops (channel full).
    pub outbound_drop: AtomicU64,
    /// Inbound message drops due to rate limiting (T123).
    pub rate_limit_drop: AtomicU64,
}

impl PeerCounters {
    /// Create a new PeerCounters with all counters at zero.
    pub fn new() -> Self {
        Self::default()
    }
}

/// Reason for a peer disconnection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisconnectReason {
    /// EOF on read (graceful close by remote peer).
    Eof,
    /// I/O or protocol error.
    Error,
    /// Local shutdown (intentional termination by this node).
    Shutdown,
}

/// Kind of inbound message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InboundMsgKind {
    /// Vote message.
    Vote,
    /// Proposal message.
    Proposal,
    /// Other message types.
    Other,
}

/// Kind of outbound message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutboundMsgKind {
    /// Vote sent to a specific peer.
    VoteSendTo,
    /// Vote broadcast to all peers.
    VoteBroadcast,
    /// Proposal broadcast to all peers.
    ProposalBroadcast,
}

/// Per-peer network metrics tracker (T90.4).
///
/// This struct tracks network metrics on a per-peer basis:
/// - Inbound message counts by type (vote, proposal, other)
/// - Outbound message counts by type and priority
/// - Disconnect/error counters
///
/// # Bounded Peer Tracking
///
/// To prevent unbounded memory growth, only up to `MAX_TRACKED_PEERS` peers
/// are tracked individually. Additional peers are aggregated under an
/// "overflow" counter.
///
/// # PeerId Representation
///
/// PeerIds are represented as decimal strings (e.g., "42") in metrics output
/// for consistency and human readability.
///
/// # Thread Safety
///
/// All operations are thread-safe using RwLock for the peer map and atomic
/// operations for counters.
#[derive(Debug)]
pub struct PeerNetworkMetrics {
    /// Per-peer counters, keyed by PeerId.
    peers: RwLock<HashMap<PeerId, PeerCounters>>,
    /// Overflow counter for peers beyond MAX_TRACKED_PEERS.
    overflow: PeerCounters,
    /// Number of peers that were tracked but exceeded the limit.
    overflow_peer_count: AtomicU64,
}

impl Default for PeerNetworkMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl PeerNetworkMetrics {
    /// Create a new PeerNetworkMetrics instance.
    pub fn new() -> Self {
        PeerNetworkMetrics {
            peers: RwLock::new(HashMap::new()),
            overflow: PeerCounters::new(),
            overflow_peer_count: AtomicU64::new(0),
        }
    }

    /// Ensure a peer entry exists, returning true if the peer is individually tracked.
    fn ensure_peer_entry(&self, peer_id: PeerId) -> bool {
        // Fast path: check if peer already exists
        {
            let peers = match self.peers.read() {
                Ok(p) => p,
                Err(_) => return false,
            };
            if peers.contains_key(&peer_id) {
                return true;
            }
        }

        // Slow path: try to insert
        let mut peers = match self.peers.write() {
            Ok(p) => p,
            Err(_) => return false,
        };

        // Double-check after acquiring write lock
        if peers.contains_key(&peer_id) {
            return true;
        }

        // Check capacity
        if peers.len() >= MAX_TRACKED_PEERS {
            self.overflow_peer_count.fetch_add(1, Ordering::Relaxed);
            return false;
        }

        peers.insert(peer_id, PeerCounters::new());
        true
    }

    /// Increment inbound message counter for a peer.
    pub fn inc_inbound(&self, peer_id: PeerId, kind: InboundMsgKind) {
        if self.ensure_peer_entry(peer_id) {
            let peers = match self.peers.read() {
                Ok(p) => p,
                Err(_) => return,
            };
            if let Some(counters) = peers.get(&peer_id) {
                match kind {
                    InboundMsgKind::Vote => counters.inbound_vote.fetch_add(1, Ordering::Relaxed),
                    InboundMsgKind::Proposal => {
                        counters.inbound_proposal.fetch_add(1, Ordering::Relaxed)
                    }
                    InboundMsgKind::Other => counters.inbound_other.fetch_add(1, Ordering::Relaxed),
                };
            }
        } else {
            // Overflow: count in the overflow bucket
            match kind {
                InboundMsgKind::Vote => self.overflow.inbound_vote.fetch_add(1, Ordering::Relaxed),
                InboundMsgKind::Proposal => self
                    .overflow
                    .inbound_proposal
                    .fetch_add(1, Ordering::Relaxed),
                InboundMsgKind::Other => {
                    self.overflow.inbound_other.fetch_add(1, Ordering::Relaxed)
                }
            };
        }
    }

    /// Increment outbound message counter for a peer.
    pub fn inc_outbound(
        &self,
        peer_id: PeerId,
        kind: OutboundMsgKind,
        priority: ConsensusMsgPriority,
    ) {
        if self.ensure_peer_entry(peer_id) {
            let peers = match self.peers.read() {
                Ok(p) => p,
                Err(_) => return,
            };
            if let Some(counters) = peers.get(&peer_id) {
                Self::inc_outbound_counters(counters, kind, priority);
            }
        } else {
            Self::inc_outbound_counters(&self.overflow, kind, priority);
        }
    }

    /// Helper to increment outbound counters on a PeerCounters struct.
    fn inc_outbound_counters(
        counters: &PeerCounters,
        kind: OutboundMsgKind,
        priority: ConsensusMsgPriority,
    ) {
        match (kind, priority) {
            (OutboundMsgKind::VoteSendTo, ConsensusMsgPriority::Critical) => {
                counters
                    .outbound_vote_send_to_critical
                    .fetch_add(1, Ordering::Relaxed);
            }
            (OutboundMsgKind::VoteSendTo, ConsensusMsgPriority::Normal) => {
                counters
                    .outbound_vote_send_to_normal
                    .fetch_add(1, Ordering::Relaxed);
            }
            (OutboundMsgKind::VoteSendTo, ConsensusMsgPriority::Low) => {
                counters
                    .outbound_vote_send_to_low
                    .fetch_add(1, Ordering::Relaxed);
            }
            (OutboundMsgKind::VoteBroadcast, ConsensusMsgPriority::Critical) => {
                counters
                    .outbound_vote_broadcast_critical
                    .fetch_add(1, Ordering::Relaxed);
            }
            (OutboundMsgKind::VoteBroadcast, ConsensusMsgPriority::Normal) => {
                counters
                    .outbound_vote_broadcast_normal
                    .fetch_add(1, Ordering::Relaxed);
            }
            (OutboundMsgKind::VoteBroadcast, ConsensusMsgPriority::Low) => {
                counters
                    .outbound_vote_broadcast_low
                    .fetch_add(1, Ordering::Relaxed);
            }
            (OutboundMsgKind::ProposalBroadcast, ConsensusMsgPriority::Critical) => {
                counters
                    .outbound_proposal_broadcast_critical
                    .fetch_add(1, Ordering::Relaxed);
            }
            (OutboundMsgKind::ProposalBroadcast, ConsensusMsgPriority::Normal) => {
                counters
                    .outbound_proposal_broadcast_normal
                    .fetch_add(1, Ordering::Relaxed);
            }
            (OutboundMsgKind::ProposalBroadcast, ConsensusMsgPriority::Low) => {
                counters
                    .outbound_proposal_broadcast_low
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Increment disconnect counter for a peer.
    pub fn inc_disconnect(&self, peer_id: PeerId, reason: DisconnectReason) {
        if self.ensure_peer_entry(peer_id) {
            let peers = match self.peers.read() {
                Ok(p) => p,
                Err(_) => return,
            };
            if let Some(counters) = peers.get(&peer_id) {
                match reason {
                    DisconnectReason::Eof => {
                        counters.disconnect_eof.fetch_add(1, Ordering::Relaxed)
                    }
                    DisconnectReason::Error => {
                        counters.disconnect_error.fetch_add(1, Ordering::Relaxed)
                    }
                    DisconnectReason::Shutdown => {
                        counters.disconnect_shutdown.fetch_add(1, Ordering::Relaxed)
                    }
                };
            }
        } else {
            match reason {
                DisconnectReason::Eof => {
                    self.overflow.disconnect_eof.fetch_add(1, Ordering::Relaxed)
                }
                DisconnectReason::Error => self
                    .overflow
                    .disconnect_error
                    .fetch_add(1, Ordering::Relaxed),
                DisconnectReason::Shutdown => self
                    .overflow
                    .disconnect_shutdown
                    .fetch_add(1, Ordering::Relaxed),
            };
        }
    }

    /// Increment outbound drop counter for a peer.
    pub fn inc_outbound_drop(&self, peer_id: PeerId) {
        if self.ensure_peer_entry(peer_id) {
            let peers = match self.peers.read() {
                Ok(p) => p,
                Err(_) => return,
            };
            if let Some(counters) = peers.get(&peer_id) {
                counters.outbound_drop.fetch_add(1, Ordering::Relaxed);
            }
        } else {
            self.overflow.outbound_drop.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Increment rate limit drop counter for a peer (T123).
    ///
    /// This is called when an inbound message from a peer is dropped due to
    /// per-peer rate limiting.
    pub fn inc_rate_limit_drop(&self, peer_id: PeerId) {
        if self.ensure_peer_entry(peer_id) {
            let peers = match self.peers.read() {
                Ok(p) => p,
                Err(_) => return,
            };
            if let Some(counters) = peers.get(&peer_id) {
                counters.rate_limit_drop.fetch_add(1, Ordering::Relaxed);
            }
        } else {
            self.overflow
                .rate_limit_drop
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Get rate limit drop count for a specific peer (T123).
    pub fn peer_rate_limit_drop_count(&self, peer_id: PeerId) -> Option<u64> {
        let peers = self.peers.read().ok()?;
        let counters = peers.get(&peer_id)?;
        Some(counters.rate_limit_drop.load(Ordering::Relaxed))
    }

    /// Get total rate limit drop count across all tracked peers (T123).
    pub fn total_rate_limit_drops(&self) -> u64 {
        let mut total = 0u64;
        if let Ok(peers) = self.peers.read() {
            for counters in peers.values() {
                total += counters.rate_limit_drop.load(Ordering::Relaxed);
            }
        }
        total += self.overflow.rate_limit_drop.load(Ordering::Relaxed);
        total
    }

    /// Get the number of tracked peers.
    pub fn tracked_peer_count(&self) -> usize {
        self.peers.read().map(|p| p.len()).unwrap_or(0)
    }

    /// Get the number of overflow peers (those not individually tracked).
    pub fn overflow_peer_count(&self) -> u64 {
        self.overflow_peer_count.load(Ordering::Relaxed)
    }

    /// Get inbound counts for a specific peer.
    pub fn peer_inbound_counts(&self, peer_id: PeerId) -> Option<(u64, u64, u64)> {
        let peers = self.peers.read().ok()?;
        let counters = peers.get(&peer_id)?;
        Some((
            counters.inbound_vote.load(Ordering::Relaxed),
            counters.inbound_proposal.load(Ordering::Relaxed),
            counters.inbound_other.load(Ordering::Relaxed),
        ))
    }

    /// Get disconnect counts for a specific peer (eof, error, shutdown).
    pub fn peer_disconnect_counts(&self, peer_id: PeerId) -> Option<(u64, u64, u64)> {
        let peers = self.peers.read().ok()?;
        let counters = peers.get(&peer_id)?;
        Some((
            counters.disconnect_eof.load(Ordering::Relaxed),
            counters.disconnect_error.load(Ordering::Relaxed),
            counters.disconnect_shutdown.load(Ordering::Relaxed),
        ))
    }

    /// Format per-peer metrics as Prometheus-style output.
    ///
    /// # Format
    ///
    /// ```text
    /// consensus_net_peer_inbound_total{peer="42",kind="vote"} 123
    /// consensus_net_peer_inbound_total{peer="42",kind="proposal"} 45
    /// consensus_net_peer_outbound_total{peer="42",kind="vote_send_to",priority="critical"} 67
    /// consensus_net_peer_disconnect_total{peer="42",reason="eof"} 1
    /// ```
    pub fn format_metrics(&self) -> String {
        let mut output = String::new();
        output.push_str("\n# Per-peer network metrics (T90.4)\n");

        let peers = match self.peers.read() {
            Ok(p) => p,
            Err(_) => return output,
        };

        // Sort peer IDs for deterministic output
        let mut peer_ids: Vec<_> = peers.keys().copied().collect();
        peer_ids.sort_by_key(|p| p.0);

        for peer_id in peer_ids {
            if let Some(counters) = peers.get(&peer_id) {
                let peer_str = peer_id.0.to_string();

                // Inbound metrics
                let inbound_vote = counters.inbound_vote.load(Ordering::Relaxed);
                let inbound_proposal = counters.inbound_proposal.load(Ordering::Relaxed);
                let inbound_other = counters.inbound_other.load(Ordering::Relaxed);

                if inbound_vote > 0 {
                    output.push_str(&format!(
                        "consensus_net_peer_inbound_total{{peer=\"{}\",kind=\"vote\"}} {}\n",
                        peer_str, inbound_vote
                    ));
                }
                if inbound_proposal > 0 {
                    output.push_str(&format!(
                        "consensus_net_peer_inbound_total{{peer=\"{}\",kind=\"proposal\"}} {}\n",
                        peer_str, inbound_proposal
                    ));
                }
                if inbound_other > 0 {
                    output.push_str(&format!(
                        "consensus_net_peer_inbound_total{{peer=\"{}\",kind=\"other\"}} {}\n",
                        peer_str, inbound_other
                    ));
                }

                // Outbound metrics
                Self::format_outbound_metric(
                    &mut output,
                    &peer_str,
                    "vote_send_to",
                    "critical",
                    counters
                        .outbound_vote_send_to_critical
                        .load(Ordering::Relaxed),
                );
                Self::format_outbound_metric(
                    &mut output,
                    &peer_str,
                    "vote_send_to",
                    "normal",
                    counters
                        .outbound_vote_send_to_normal
                        .load(Ordering::Relaxed),
                );
                Self::format_outbound_metric(
                    &mut output,
                    &peer_str,
                    "vote_send_to",
                    "low",
                    counters.outbound_vote_send_to_low.load(Ordering::Relaxed),
                );
                Self::format_outbound_metric(
                    &mut output,
                    &peer_str,
                    "vote_broadcast",
                    "critical",
                    counters
                        .outbound_vote_broadcast_critical
                        .load(Ordering::Relaxed),
                );
                Self::format_outbound_metric(
                    &mut output,
                    &peer_str,
                    "vote_broadcast",
                    "normal",
                    counters
                        .outbound_vote_broadcast_normal
                        .load(Ordering::Relaxed),
                );
                Self::format_outbound_metric(
                    &mut output,
                    &peer_str,
                    "vote_broadcast",
                    "low",
                    counters.outbound_vote_broadcast_low.load(Ordering::Relaxed),
                );
                Self::format_outbound_metric(
                    &mut output,
                    &peer_str,
                    "proposal_broadcast",
                    "critical",
                    counters
                        .outbound_proposal_broadcast_critical
                        .load(Ordering::Relaxed),
                );
                Self::format_outbound_metric(
                    &mut output,
                    &peer_str,
                    "proposal_broadcast",
                    "normal",
                    counters
                        .outbound_proposal_broadcast_normal
                        .load(Ordering::Relaxed),
                );
                Self::format_outbound_metric(
                    &mut output,
                    &peer_str,
                    "proposal_broadcast",
                    "low",
                    counters
                        .outbound_proposal_broadcast_low
                        .load(Ordering::Relaxed),
                );

                // Disconnect metrics
                let disconnect_eof = counters.disconnect_eof.load(Ordering::Relaxed);
                let disconnect_error = counters.disconnect_error.load(Ordering::Relaxed);
                let disconnect_shutdown = counters.disconnect_shutdown.load(Ordering::Relaxed);
                if disconnect_eof > 0 {
                    output.push_str(&format!(
                        "consensus_net_peer_disconnect_total{{peer=\"{}\",reason=\"eof\"}} {}\n",
                        peer_str, disconnect_eof
                    ));
                }
                if disconnect_error > 0 {
                    output.push_str(&format!(
                        "consensus_net_peer_disconnect_total{{peer=\"{}\",reason=\"error\"}} {}\n",
                        peer_str, disconnect_error
                    ));
                }
                if disconnect_shutdown > 0 {
                    output.push_str(&format!(
                        "consensus_net_peer_disconnect_total{{peer=\"{}\",reason=\"shutdown\"}} {}\n",
                        peer_str, disconnect_shutdown
                    ));
                }

                // Drop metrics
                let outbound_drop = counters.outbound_drop.load(Ordering::Relaxed);
                if outbound_drop > 0 {
                    output.push_str(&format!(
                        "consensus_net_peer_outbound_drop_total{{peer=\"{}\"}} {}\n",
                        peer_str, outbound_drop
                    ));
                }

                // Rate limit drop metrics (T123)
                let rate_limit_drop = counters.rate_limit_drop.load(Ordering::Relaxed);
                if rate_limit_drop > 0 {
                    output.push_str(&format!(
                        "qbind_net_per_peer_drops_total{{peer=\"{}\",reason=\"rate_limit\"}} {}\n",
                        peer_str, rate_limit_drop
                    ));
                }
            }
        }

        // Overflow metrics
        let overflow_count = self.overflow_peer_count.load(Ordering::Relaxed);
        if overflow_count > 0 {
            output.push_str(&format!(
                "consensus_net_peer_overflow_count {}\n",
                overflow_count
            ));
            // Include aggregate overflow counters
            let inbound_vote = self.overflow.inbound_vote.load(Ordering::Relaxed);
            let inbound_proposal = self.overflow.inbound_proposal.load(Ordering::Relaxed);
            let inbound_other = self.overflow.inbound_other.load(Ordering::Relaxed);
            if inbound_vote > 0 {
                output.push_str(&format!(
                    "consensus_net_peer_inbound_total{{peer=\"overflow\",kind=\"vote\"}} {}\n",
                    inbound_vote
                ));
            }
            if inbound_proposal > 0 {
                output.push_str(&format!(
                    "consensus_net_peer_inbound_total{{peer=\"overflow\",kind=\"proposal\"}} {}\n",
                    inbound_proposal
                ));
            }
            if inbound_other > 0 {
                output.push_str(&format!(
                    "consensus_net_peer_inbound_total{{peer=\"overflow\",kind=\"other\"}} {}\n",
                    inbound_other
                ));
            }
            // Overflow rate limit drops (T123)
            let rate_limit_drop = self.overflow.rate_limit_drop.load(Ordering::Relaxed);
            if rate_limit_drop > 0 {
                output.push_str(&format!(
                    "qbind_net_per_peer_drops_total{{peer=\"overflow\",reason=\"rate_limit\"}} {}\n",
                    rate_limit_drop
                ));
            }
        }

        output
    }

    /// Helper to format a single outbound metric line (only if count > 0).
    fn format_outbound_metric(
        output: &mut String,
        peer_str: &str,
        kind: &str,
        priority: &str,
        count: u64,
    ) {
        if count > 0 {
            output.push_str(&format!(
                "consensus_net_peer_outbound_total{{peer=\"{}\",kind=\"{}\",priority=\"{}\"}} {}\n",
                peer_str, kind, priority, count
            ));
        }
    }
}

// ============================================================================
// RuntimeMetrics - Event loop and processing tracking
// ============================================================================

/// Metrics for the async node runtime event loop.
///
/// Tracks consensus events processed by `AsyncNodeRunner` and provides
/// insight into the balance between timer ticks and network events.
///
/// # Prometheus-style naming
///
/// - `consensus_events_total{kind="tick"}` → `events_tick_total()`
/// - `consensus_events_total{kind="incoming_message"}` → `events_incoming_message_total()`
/// - `consensus_events_total{kind="shutdown"}` → `events_shutdown_total()`
#[derive(Debug, Default)]
pub struct RuntimeMetrics {
    // Event counters
    events_tick_total: AtomicU64,
    events_incoming_message_total: AtomicU64,
    events_shutdown_total: AtomicU64,

    // Processing rate (updated periodically)
    ticks_per_second: AtomicU64,
}

impl RuntimeMetrics {
    /// Create a new metrics instance with all counters at zero.
    pub fn new() -> Self {
        Self::default()
    }

    // ========================================================================
    // Event counters
    // ========================================================================

    /// Get count of tick events processed.
    pub fn events_tick_total(&self) -> u64 {
        self.events_tick_total.load(Ordering::Relaxed)
    }

    /// Get count of incoming message events processed.
    pub fn events_incoming_message_total(&self) -> u64 {
        self.events_incoming_message_total.load(Ordering::Relaxed)
    }

    /// Get count of shutdown events processed.
    pub fn events_shutdown_total(&self) -> u64 {
        self.events_shutdown_total.load(Ordering::Relaxed)
    }

    /// Increment tick event counter.
    pub fn inc_events_tick(&self) {
        self.events_tick_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Increment incoming message event counter.
    pub fn inc_events_incoming_message(&self) {
        self.events_incoming_message_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Increment shutdown event counter.
    pub fn inc_events_shutdown(&self) {
        self.events_shutdown_total.fetch_add(1, Ordering::Relaxed);
    }

    // ========================================================================
    // Processing rate
    // ========================================================================

    /// Get approximate ticks per second (updated periodically by runtime).
    pub fn ticks_per_second(&self) -> u64 {
        self.ticks_per_second.load(Ordering::Relaxed)
    }

    /// Set the ticks per second rate.
    pub fn set_ticks_per_second(&self, rate: u64) {
        self.ticks_per_second.store(rate, Ordering::Relaxed);
    }
}

// ============================================================================
// SpawnBlockingMetrics - Blocking task tracking
// ============================================================================

/// Metrics for `spawn_blocking` usage in the network adapter.
///
/// Tracks the number of blocking task spawns and provides coarse-grained
/// latency distribution via bucketed counters.
///
/// # Latency Buckets
///
/// Rather than a full histogram, we use simple bucket counters:
/// - `< 1ms`: Very fast operations
/// - `1ms - 10ms`: Normal operations
/// - `10ms - 100ms`: Slow operations
/// - `> 100ms`: Very slow operations (may indicate contention)
///
/// This approach avoids external histogram dependencies while providing
/// useful latency visibility.
#[derive(Debug, Default)]
pub struct SpawnBlockingMetrics {
    // Total spawn_blocking calls
    spawn_blocking_total: AtomicU64,

    // Latency bucket counters
    latency_under_1ms: AtomicU64,
    latency_1ms_to_10ms: AtomicU64,
    latency_10ms_to_100ms: AtomicU64,
    latency_over_100ms: AtomicU64,
}

impl SpawnBlockingMetrics {
    /// Create a new metrics instance with all counters at zero.
    pub fn new() -> Self {
        Self::default()
    }

    /// Get total count of spawn_blocking calls.
    pub fn spawn_blocking_total(&self) -> u64 {
        self.spawn_blocking_total.load(Ordering::Relaxed)
    }

    /// Increment spawn_blocking counter.
    pub fn inc_spawn_blocking(&self) {
        self.spawn_blocking_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Get count of operations completing in < 1ms.
    pub fn latency_under_1ms(&self) -> u64 {
        self.latency_under_1ms.load(Ordering::Relaxed)
    }

    /// Get count of operations completing in 1ms - 10ms.
    pub fn latency_1ms_to_10ms(&self) -> u64 {
        self.latency_1ms_to_10ms.load(Ordering::Relaxed)
    }

    /// Get count of operations completing in 10ms - 100ms.
    pub fn latency_10ms_to_100ms(&self) -> u64 {
        self.latency_10ms_to_100ms.load(Ordering::Relaxed)
    }

    /// Get count of operations completing in > 100ms.
    pub fn latency_over_100ms(&self) -> u64 {
        self.latency_over_100ms.load(Ordering::Relaxed)
    }

    /// Record a spawn_blocking operation with its duration.
    ///
    /// This increments the total counter and the appropriate latency bucket.
    pub fn record_blocking_duration(&self, duration: std::time::Duration) {
        self.inc_spawn_blocking();

        let millis = duration.as_millis();
        if millis < 1 {
            self.latency_under_1ms.fetch_add(1, Ordering::Relaxed);
        } else if millis < 10 {
            self.latency_1ms_to_10ms.fetch_add(1, Ordering::Relaxed);
        } else if millis < 100 {
            self.latency_10ms_to_100ms.fetch_add(1, Ordering::Relaxed);
        } else {
            self.latency_over_100ms.fetch_add(1, Ordering::Relaxed);
        }
    }
}

// ============================================================================
// ConsensusRoundMetrics - Consensus view/round duration tracking (T90.5)
// ============================================================================

/// Metrics for consensus round/view duration tracking.
///
/// Tracks how long each consensus view takes, which is useful for:
/// - Understanding consensus performance under load
/// - Debugging pacemaker timing behavior
/// - Identifying slow rounds that may indicate network issues
///
/// # Definition of "View Duration"
///
/// View duration is measured as the time between:
/// - The current view `v` being activated (via `advance_view()` or `set_view()`)
/// - The next view `v+1` being activated
///
/// This definition is independent of whether a commit occurred during the view.
///
/// # Caveats
///
/// - The first view duration after a restart includes time since the engine was
///   initialized, which may be longer than a typical view. This is acceptable
///   and documented.
/// - View durations are monotonic (using `std::time::Instant`), not wall-clock time.
///
/// # Thread Safety
///
/// All counters use `AtomicU64` with relaxed ordering, following the pattern
/// of other metrics in this module.
#[derive(Debug, Default)]
pub struct ConsensusRoundMetrics {
    /// Total number of view transitions observed.
    view_durations_count: AtomicU64,

    /// Sum of all view durations in milliseconds.
    view_durations_total_ms: AtomicU64,

    // Latency bucket counters (cumulative style for Prometheus histograms)
    /// Count of views completing in < 100ms.
    bucket_under_100ms: AtomicU64,
    /// Count of views completing in < 500ms.
    bucket_under_500ms: AtomicU64,
    /// Count of views completing in < 2000ms.
    bucket_under_2s: AtomicU64,
    /// Count of all views (equivalent to +Inf bucket).
    bucket_inf: AtomicU64,
}

impl ConsensusRoundMetrics {
    /// Create a new metrics instance with all counters at zero.
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a view duration.
    ///
    /// This method increments the count, adds to the total, and updates
    /// the appropriate histogram bucket.
    ///
    /// # Arguments
    ///
    /// * `duration` - The duration of the view (from activation to next view activation)
    pub fn record_view_duration(&self, duration: std::time::Duration) {
        let millis = duration.as_millis() as u64;

        // Increment count and total
        self.view_durations_count.fetch_add(1, Ordering::Relaxed);
        self.view_durations_total_ms
            .fetch_add(millis, Ordering::Relaxed);

        // Update histogram buckets (cumulative)
        // All durations count in +Inf bucket
        self.bucket_inf.fetch_add(1, Ordering::Relaxed);

        // Count in appropriate buckets (cumulative style)
        if millis < 2000 {
            self.bucket_under_2s.fetch_add(1, Ordering::Relaxed);
        }
        if millis < 500 {
            self.bucket_under_500ms.fetch_add(1, Ordering::Relaxed);
        }
        if millis < 100 {
            self.bucket_under_100ms.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Get the total count of view transitions.
    pub fn view_durations_count(&self) -> u64 {
        self.view_durations_count.load(Ordering::Relaxed)
    }

    /// Get the sum of all view durations in milliseconds.
    pub fn view_durations_total_ms(&self) -> u64 {
        self.view_durations_total_ms.load(Ordering::Relaxed)
    }

    /// Get histogram bucket counts as (under_100ms, under_500ms, under_2s, inf).
    ///
    /// These are cumulative counts per Prometheus histogram conventions.
    pub fn bucket_counts(&self) -> (u64, u64, u64, u64) {
        (
            self.bucket_under_100ms.load(Ordering::Relaxed),
            self.bucket_under_500ms.load(Ordering::Relaxed),
            self.bucket_under_2s.load(Ordering::Relaxed),
            self.bucket_inf.load(Ordering::Relaxed),
        )
    }
}

// Implement ViewDurationRecorder for ConsensusRoundMetrics
// This allows ConsensusRoundMetrics to be used directly with BasicHotStuffEngine
impl qbind_consensus::ViewDurationRecorder for ConsensusRoundMetrics {
    fn record_view_duration(&self, duration: std::time::Duration, _from_view: u64, _to_view: u64) {
        // Delegate to the internal method
        ConsensusRoundMetrics::record_view_duration(self, duration);
    }
}

// ============================================================================
// ConnectionLimitMetrics - Connection limit rejection tracking (T105)
// ============================================================================

/// Metrics for connection limit enforcement (T105).
///
/// Tracks the number of connections rejected because the peer limit was exceeded.
/// Separate counters are maintained for inbound and outbound rejections.
///
/// # Prometheus-style naming
///
/// - `async_peer_inbound_rejected_limit_total` → `inbound_rejected_total()`
/// - `async_peer_outbound_rejected_limit_total` → `outbound_rejected_total()`
///
/// # Thread Safety
///
/// All counters use `AtomicU64` with relaxed ordering for performance.
#[derive(Debug, Default)]
pub struct ConnectionLimitMetrics {
    /// Number of inbound connections rejected because the peer limit was exceeded.
    inbound_rejected_limit: AtomicU64,
    /// Number of outbound connections rejected because the peer limit was exceeded.
    outbound_rejected_limit: AtomicU64,
}

impl ConnectionLimitMetrics {
    /// Create a new metrics instance with all counters at zero.
    pub fn new() -> Self {
        Self::default()
    }

    /// Get count of inbound connections rejected due to limit.
    pub fn inbound_rejected_total(&self) -> u64 {
        self.inbound_rejected_limit.load(Ordering::Relaxed)
    }

    /// Get count of outbound connections rejected due to limit.
    pub fn outbound_rejected_total(&self) -> u64 {
        self.outbound_rejected_limit.load(Ordering::Relaxed)
    }

    /// Increment the inbound rejection counter.
    pub fn inc_inbound_rejected(&self) {
        self.inbound_rejected_limit.fetch_add(1, Ordering::Relaxed);
    }

    /// Increment the outbound rejection counter.
    pub fn inc_outbound_rejected(&self) {
        self.outbound_rejected_limit.fetch_add(1, Ordering::Relaxed);
    }

    /// Get total rejections (inbound + outbound).
    pub fn total_rejected(&self) -> u64 {
        self.inbound_rejected_total() + self.outbound_rejected_total()
    }

    /// Format metrics as Prometheus-style output.
    pub fn format_metrics(&self) -> String {
        let mut output = String::new();
        output.push_str("\n# Connection limit metrics (T105)\n");
        output.push_str(&format!(
            "async_peer_inbound_rejected_limit_total {}\n",
            self.inbound_rejected_total()
        ));
        output.push_str(&format!(
            "async_peer_outbound_rejected_limit_total {}\n",
            self.outbound_rejected_total()
        ));
        output
    }
}

// ============================================================================
// StorageMetrics - RocksDB storage operation latency tracking (T107)
// ============================================================================

/// Storage operation types for latency tracking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageOp {
    /// put_block operation.
    PutBlock,
    /// put_qc operation.
    PutQc,
    /// put_last_committed operation.
    PutLastCommitted,
    /// put_current_epoch operation.
    PutCurrentEpoch,
    /// get_block operation.
    GetBlock,
    /// get_qc operation.
    GetQc,
    /// get_last_committed operation.
    GetLastCommitted,
    /// get_current_epoch operation.
    GetCurrentEpoch,
}

impl StorageOp {
    /// Get the string label for this operation (used in metrics output).
    pub fn label(&self) -> &'static str {
        match self {
            StorageOp::PutBlock => "put_block",
            StorageOp::PutQc => "put_qc",
            StorageOp::PutLastCommitted => "put_last_committed",
            StorageOp::PutCurrentEpoch => "put_current_epoch",
            StorageOp::GetBlock => "get_block",
            StorageOp::GetQc => "get_qc",
            StorageOp::GetLastCommitted => "get_last_committed",
            StorageOp::GetCurrentEpoch => "get_current_epoch",
        }
    }
}

/// Metrics for a single storage operation type.
///
/// Tracks count, total duration, and histogram buckets for latency.
#[derive(Debug, Default)]
struct StorageOpMetrics {
    /// Total count of this operation.
    count: AtomicU64,
    /// Total duration in milliseconds for this operation.
    total_ms: AtomicU64,
    /// Count of operations completing in < 1ms.
    bucket_under_1ms: AtomicU64,
    /// Count of operations completing in 1ms - 10ms.
    bucket_1ms_to_10ms: AtomicU64,
    /// Count of operations completing in 10ms - 100ms.
    bucket_10ms_to_100ms: AtomicU64,
    /// Count of operations completing in > 100ms.
    bucket_over_100ms: AtomicU64,
}

impl StorageOpMetrics {
    fn record(&self, duration: std::time::Duration) {
        let millis = duration.as_millis() as u64;
        self.count.fetch_add(1, Ordering::Relaxed);
        self.total_ms.fetch_add(millis, Ordering::Relaxed);

        if millis < 1 {
            self.bucket_under_1ms.fetch_add(1, Ordering::Relaxed);
        } else if millis < 10 {
            self.bucket_1ms_to_10ms.fetch_add(1, Ordering::Relaxed);
        } else if millis < 100 {
            self.bucket_10ms_to_100ms.fetch_add(1, Ordering::Relaxed);
        } else {
            self.bucket_over_100ms.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn count(&self) -> u64 {
        self.count.load(Ordering::Relaxed)
    }

    fn total_ms(&self) -> u64 {
        self.total_ms.load(Ordering::Relaxed)
    }

    fn buckets(&self) -> (u64, u64, u64, u64) {
        (
            self.bucket_under_1ms.load(Ordering::Relaxed),
            self.bucket_1ms_to_10ms.load(Ordering::Relaxed),
            self.bucket_10ms_to_100ms.load(Ordering::Relaxed),
            self.bucket_over_100ms.load(Ordering::Relaxed),
        )
    }
}

/// Metrics for RocksDB consensus storage operations (T107).
///
/// Tracks latency histograms for key storage operations:
/// - put_block, put_qc, put_last_committed, put_current_epoch
/// - get_block, get_qc, get_last_committed, get_current_epoch
///
/// # Latency Buckets
///
/// Each operation tracks a simple histogram with 4 buckets:
/// - `< 1ms`: Very fast operations
/// - `1ms - 10ms`: Normal operations
/// - `10ms - 100ms`: Slow operations
/// - `> 100ms`: Very slow operations (may indicate disk issues)
///
/// # Thread Safety
///
/// All counters use `AtomicU64` with relaxed ordering for performance.
/// This is acceptable for observability where exact ordering is not required.
///
/// # Prometheus-style naming
///
/// Output format in `format_metrics()`:
/// ```text
/// eezo_storage_op_duration_ms_count{op="put_block"} 42
/// eezo_storage_op_duration_ms_sum{op="put_block"} 100
/// eezo_storage_op_duration_ms_bucket{op="put_block",le="1"} 30
/// eezo_storage_op_duration_ms_bucket{op="put_block",le="10"} 38
/// eezo_storage_op_duration_ms_bucket{op="put_block",le="100"} 41
/// eezo_storage_op_duration_ms_bucket{op="put_block",le="+Inf"} 42
/// ```
#[derive(Debug, Default)]
pub struct StorageMetrics {
    put_block: StorageOpMetrics,
    put_qc: StorageOpMetrics,
    put_last_committed: StorageOpMetrics,
    put_current_epoch: StorageOpMetrics,
    get_block: StorageOpMetrics,
    get_qc: StorageOpMetrics,
    get_last_committed: StorageOpMetrics,
    get_current_epoch: StorageOpMetrics,
}

impl StorageMetrics {
    /// Create a new metrics instance with all counters at zero.
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a storage operation duration.
    ///
    /// This increments the count, adds to the total duration, and updates
    /// the appropriate histogram bucket.
    pub fn record(&self, op: StorageOp, duration: std::time::Duration) {
        match op {
            StorageOp::PutBlock => self.put_block.record(duration),
            StorageOp::PutQc => self.put_qc.record(duration),
            StorageOp::PutLastCommitted => self.put_last_committed.record(duration),
            StorageOp::PutCurrentEpoch => self.put_current_epoch.record(duration),
            StorageOp::GetBlock => self.get_block.record(duration),
            StorageOp::GetQc => self.get_qc.record(duration),
            StorageOp::GetLastCommitted => self.get_last_committed.record(duration),
            StorageOp::GetCurrentEpoch => self.get_current_epoch.record(duration),
        }
    }

    /// Get the count for a specific operation.
    pub fn op_count(&self, op: StorageOp) -> u64 {
        match op {
            StorageOp::PutBlock => self.put_block.count(),
            StorageOp::PutQc => self.put_qc.count(),
            StorageOp::PutLastCommitted => self.put_last_committed.count(),
            StorageOp::PutCurrentEpoch => self.put_current_epoch.count(),
            StorageOp::GetBlock => self.get_block.count(),
            StorageOp::GetQc => self.get_qc.count(),
            StorageOp::GetLastCommitted => self.get_last_committed.count(),
            StorageOp::GetCurrentEpoch => self.get_current_epoch.count(),
        }
    }

    /// Get the total duration in milliseconds for a specific operation.
    pub fn op_total_ms(&self, op: StorageOp) -> u64 {
        match op {
            StorageOp::PutBlock => self.put_block.total_ms(),
            StorageOp::PutQc => self.put_qc.total_ms(),
            StorageOp::PutLastCommitted => self.put_last_committed.total_ms(),
            StorageOp::PutCurrentEpoch => self.put_current_epoch.total_ms(),
            StorageOp::GetBlock => self.get_block.total_ms(),
            StorageOp::GetQc => self.get_qc.total_ms(),
            StorageOp::GetLastCommitted => self.get_last_committed.total_ms(),
            StorageOp::GetCurrentEpoch => self.get_current_epoch.total_ms(),
        }
    }

    /// Get histogram bucket counts for a specific operation.
    ///
    /// Returns (under_1ms, 1ms_to_10ms, 10ms_to_100ms, over_100ms).
    pub fn op_buckets(&self, op: StorageOp) -> (u64, u64, u64, u64) {
        match op {
            StorageOp::PutBlock => self.put_block.buckets(),
            StorageOp::PutQc => self.put_qc.buckets(),
            StorageOp::PutLastCommitted => self.put_last_committed.buckets(),
            StorageOp::PutCurrentEpoch => self.put_current_epoch.buckets(),
            StorageOp::GetBlock => self.get_block.buckets(),
            StorageOp::GetQc => self.get_qc.buckets(),
            StorageOp::GetLastCommitted => self.get_last_committed.buckets(),
            StorageOp::GetCurrentEpoch => self.get_current_epoch.buckets(),
        }
    }

    /// Format metrics for a single operation as Prometheus-style output.
    fn format_op_metrics(&self, output: &mut String, op: StorageOp) {
        let label = op.label();
        let count = self.op_count(op);
        let sum = self.op_total_ms(op);
        let (b1, b10, b100, binf) = self.op_buckets(op);

        // Cumulative histogram buckets
        let cum_1 = b1;
        let cum_10 = b1 + b10;
        let cum_100 = b1 + b10 + b100;
        let cum_inf = b1 + b10 + b100 + binf;

        output.push_str(&format!(
            "eezo_storage_op_duration_ms_count{{op=\"{}\"}} {}\n",
            label, count
        ));
        output.push_str(&format!(
            "eezo_storage_op_duration_ms_sum{{op=\"{}\"}} {}\n",
            label, sum
        ));
        output.push_str(&format!(
            "eezo_storage_op_duration_ms_bucket{{op=\"{}\",le=\"1\"}} {}\n",
            label, cum_1
        ));
        output.push_str(&format!(
            "eezo_storage_op_duration_ms_bucket{{op=\"{}\",le=\"10\"}} {}\n",
            label, cum_10
        ));
        output.push_str(&format!(
            "eezo_storage_op_duration_ms_bucket{{op=\"{}\",le=\"100\"}} {}\n",
            label, cum_100
        ));
        output.push_str(&format!(
            "eezo_storage_op_duration_ms_bucket{{op=\"{}\",le=\"+Inf\"}} {}\n",
            label, cum_inf
        ));
    }

    /// Format all storage metrics as Prometheus-style output.
    pub fn format_metrics(&self) -> String {
        let mut output = String::new();
        output.push_str("\n# Storage operation latency metrics (T107)\n");

        // Format metrics for all operations
        self.format_op_metrics(&mut output, StorageOp::PutBlock);
        self.format_op_metrics(&mut output, StorageOp::PutQc);
        self.format_op_metrics(&mut output, StorageOp::PutLastCommitted);
        self.format_op_metrics(&mut output, StorageOp::PutCurrentEpoch);
        self.format_op_metrics(&mut output, StorageOp::GetBlock);
        self.format_op_metrics(&mut output, StorageOp::GetQc);
        self.format_op_metrics(&mut output, StorageOp::GetLastCommitted);
        self.format_op_metrics(&mut output, StorageOp::GetCurrentEpoch);

        output
    }
}

// ============================================================================
// CommitMetrics - Commit latency tracking (T107)
// ============================================================================

/// Metrics for HotStuff commit latency (T107).
///
/// Tracks the time from commit trigger to completion, including persistence.
/// This measures the full commit path as seen by the harness.
///
/// # Latency Buckets
///
/// Simple histogram with 4 buckets:
/// - `< 1ms`: Very fast commits
/// - `1ms - 10ms`: Normal commits
/// - `10ms - 100ms`: Slow commits
/// - `> 100ms`: Very slow commits (may indicate persistence issues)
///
/// # Thread Safety
///
/// All counters use `AtomicU64` with relaxed ordering for performance.
///
/// # Prometheus-style naming
///
/// Output format in `format_metrics()`:
/// ```text
/// eezo_commit_latency_ms_count 42
/// eezo_commit_latency_ms_sum 100
/// eezo_commit_latency_ms_bucket{le="1"} 30
/// eezo_commit_latency_ms_bucket{le="10"} 38
/// eezo_commit_latency_ms_bucket{le="100"} 41
/// eezo_commit_latency_ms_bucket{le="+Inf"} 42
/// ```
#[derive(Debug, Default)]
pub struct CommitMetrics {
    /// Total number of commits.
    commit_count: AtomicU64,
    /// Total commit duration in milliseconds.
    commit_total_ms: AtomicU64,
    /// Count of commits completing in < 1ms.
    bucket_under_1ms: AtomicU64,
    /// Count of commits completing in 1ms - 10ms.
    bucket_1ms_to_10ms: AtomicU64,
    /// Count of commits completing in 10ms - 100ms.
    bucket_10ms_to_100ms: AtomicU64,
    /// Count of commits completing in > 100ms.
    bucket_over_100ms: AtomicU64,
}

impl CommitMetrics {
    /// Create a new metrics instance with all counters at zero.
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a commit duration.
    ///
    /// This increments the count, adds to the total duration, and updates
    /// the appropriate histogram bucket.
    pub fn record_commit(&self, duration: std::time::Duration) {
        let millis = duration.as_millis() as u64;
        self.commit_count.fetch_add(1, Ordering::Relaxed);
        self.commit_total_ms.fetch_add(millis, Ordering::Relaxed);

        if millis < 1 {
            self.bucket_under_1ms.fetch_add(1, Ordering::Relaxed);
        } else if millis < 10 {
            self.bucket_1ms_to_10ms.fetch_add(1, Ordering::Relaxed);
        } else if millis < 100 {
            self.bucket_10ms_to_100ms.fetch_add(1, Ordering::Relaxed);
        } else {
            self.bucket_over_100ms.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Get the total count of commits.
    pub fn commit_count(&self) -> u64 {
        self.commit_count.load(Ordering::Relaxed)
    }

    /// Get the total commit duration in milliseconds.
    pub fn commit_total_ms(&self) -> u64 {
        self.commit_total_ms.load(Ordering::Relaxed)
    }

    /// Get histogram bucket counts.
    ///
    /// Returns (under_1ms, 1ms_to_10ms, 10ms_to_100ms, over_100ms).
    pub fn bucket_counts(&self) -> (u64, u64, u64, u64) {
        (
            self.bucket_under_1ms.load(Ordering::Relaxed),
            self.bucket_1ms_to_10ms.load(Ordering::Relaxed),
            self.bucket_10ms_to_100ms.load(Ordering::Relaxed),
            self.bucket_over_100ms.load(Ordering::Relaxed),
        )
    }

    /// Format commit metrics as Prometheus-style output.
    pub fn format_metrics(&self) -> String {
        let mut output = String::new();
        output.push_str("\n# Commit latency metrics (T107)\n");

        let count = self.commit_count();
        let sum = self.commit_total_ms();
        let (b1, b10, b100, binf) = self.bucket_counts();

        // Cumulative histogram buckets
        let cum_1 = b1;
        let cum_10 = b1 + b10;
        let cum_100 = b1 + b10 + b100;
        let cum_inf = b1 + b10 + b100 + binf;

        output.push_str(&format!("eezo_commit_latency_ms_count {}\n", count));
        output.push_str(&format!("eezo_commit_latency_ms_sum {}\n", sum));
        output.push_str(&format!(
            "eezo_commit_latency_ms_bucket{{le=\"1\"}} {}\n",
            cum_1
        ));
        output.push_str(&format!(
            "eezo_commit_latency_ms_bucket{{le=\"10\"}} {}\n",
            cum_10
        ));
        output.push_str(&format!(
            "eezo_commit_latency_ms_bucket{{le=\"100\"}} {}\n",
            cum_100
        ));
        output.push_str(&format!(
            "eezo_commit_latency_ms_bucket{{le=\"+Inf\"}} {}\n",
            cum_inf
        ));

        output
    }
}

// ============================================================================
// SuiteTransitionMetrics - Suite transition tracking (T124)
// ============================================================================

/// Metrics for suite transitions across epochs.
///
/// Tracks allowed and rejected suite transitions with labels for
/// source and destination suites. This provides visibility into:
/// - How often suites change across epochs
/// - Whether transitions are upgrades or downgrades
/// - Which specific suite pairs are involved in transitions
///
/// # Prometheus-style naming
///
/// - `suite_epoch_transitions_total{from_suite="toy-sha3",to_suite="ml-dsa-44-reserved",result="ok"}`
/// - `suite_epoch_transitions_total{from_suite="ml-dsa-87-reserved",to_suite="ml-dsa-44-reserved",result="rejected"}`
///
/// # Thread Safety
///
/// All counters use `AtomicU64` with relaxed ordering for performance.
#[derive(Debug, Default)]
pub struct SuiteTransitionMetrics {
    /// Total transitions (both ok and rejected).
    total_transitions: AtomicU64,
    /// Allowed transitions (equal or stronger security).
    ok_transitions: AtomicU64,
    /// Rejected transitions (downgrades).
    rejected_transitions: AtomicU64,
    /// Runtime transitions (both ok and rejected).
    runtime_total_transitions: AtomicU64,
    /// Runtime allowed transitions.
    runtime_ok_transitions: AtomicU64,
    /// Runtime rejected transitions.
    runtime_rejected_transitions: AtomicU64,
}

impl SuiteTransitionMetrics {
    /// Create a new metrics instance with all counters at zero.
    pub fn new() -> Self {
        Self::default()
    }

    /// Record an allowed suite transition.
    ///
    /// This increments both the total counter and the ok counter.
    pub fn record_ok(&self) {
        self.total_transitions.fetch_add(1, Ordering::Relaxed);
        self.ok_transitions.fetch_add(1, Ordering::Relaxed);
    }

    /// Record a rejected suite transition.
    ///
    /// This increments both the total counter and the rejected counter.
    pub fn record_rejected(&self) {
        self.total_transitions.fetch_add(1, Ordering::Relaxed);
        self.rejected_transitions.fetch_add(1, Ordering::Relaxed);
    }

    /// Record an allowed runtime suite transition.
    ///
    /// This increments both the runtime total counter and the runtime ok counter.
    pub fn record_runtime_ok(&self) {
        self.runtime_total_transitions
            .fetch_add(1, Ordering::Relaxed);
        self.runtime_ok_transitions.fetch_add(1, Ordering::Relaxed);
    }

    /// Record a rejected runtime suite transition.
    ///
    /// This increments both the runtime total counter and the runtime rejected counter.
    pub fn record_runtime_rejected(&self) {
        self.runtime_total_transitions
            .fetch_add(1, Ordering::Relaxed);
        self.runtime_rejected_transitions
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Get total number of transitions recorded.
    pub fn total_transitions(&self) -> u64 {
        self.total_transitions.load(Ordering::Relaxed)
    }

    /// Get number of allowed transitions.
    pub fn ok_transitions(&self) -> u64 {
        self.ok_transitions.load(Ordering::Relaxed)
    }

    /// Get number of rejected transitions.
    pub fn rejected_transitions(&self) -> u64 {
        self.rejected_transitions.load(Ordering::Relaxed)
    }

    /// Get total number of runtime transitions recorded.
    pub fn runtime_total_transitions(&self) -> u64 {
        self.runtime_total_transitions.load(Ordering::Relaxed)
    }

    /// Get number of allowed runtime transitions.
    pub fn runtime_ok_transitions(&self) -> u64 {
        self.runtime_ok_transitions.load(Ordering::Relaxed)
    }

    /// Get number of rejected runtime transitions.
    pub fn runtime_rejected_transitions(&self) -> u64 {
        self.runtime_rejected_transitions.load(Ordering::Relaxed)
    }

    /// Format metrics as Prometheus-style output.
    ///
    /// Note: This provides aggregate counts only. Per-suite-pair metrics
    /// would require more complex tracking (e.g., a hashmap of counters).
    /// For T124, aggregate counts are sufficient for basic visibility.
    pub fn format_metrics(&self) -> String {
        let mut output = String::new();
        output.push_str("\n# Suite transition metrics (T124)\n");
        output.push_str(&format!(
            "suite_epoch_transitions_total{{result=\"ok\"}} {}\n",
            self.ok_transitions()
        ));
        output.push_str(&format!(
            "suite_epoch_transitions_total{{result=\"rejected\"}} {}\n",
            self.rejected_transitions()
        ));
        output.push_str(&format!(
            "suite_epoch_transitions_total{{result=\"total\"}} {}\n",
            self.total_transitions()
        ));
        output.push_str("\n# Runtime suite transition metrics (T125)\n");
        output.push_str(&format!(
            "suite_epoch_runtime_transitions_total{{result=\"ok\"}} {}\n",
            self.runtime_ok_transitions()
        ));
        output.push_str(&format!(
            "suite_epoch_runtime_transitions_total{{result=\"rejected\"}} {}\n",
            self.runtime_rejected_transitions()
        ));
        output.push_str(&format!(
            "suite_epoch_runtime_transitions_total{{result=\"total\"}} {}\n",
            self.runtime_total_transitions()
        ));
        output
    }
}

// ============================================================================
// ConsensusProgressMetrics - Consensus progress tracking (T127)
// ============================================================================

/// Metrics for consensus progress tracking (T127).
///
/// This struct provides visibility into HotStuff consensus progress:
/// - QC formation frequency
/// - Vote collection activity
/// - View/leader transitions
///
/// These metrics help operators understand:
/// - Whether consensus is making progress
/// - How often QCs are formed
/// - Whether there are stalls (no view changes over time)
///
/// # Thread Safety
///
/// All counters use `AtomicU64` with relaxed ordering, following the pattern
/// of other metrics in this module.
///
/// # Prometheus-style naming
///
/// Output format in `format_metrics()`:
/// ```text
/// qbind_consensus_qcs_formed_total 42
/// qbind_consensus_votes_observed_total 1234
/// qbind_consensus_votes_observed_current_view 12
/// qbind_consensus_view_changes_total 41
/// qbind_consensus_leader_changes_total 41
/// ```
#[derive(Debug, Default)]
pub struct ConsensusProgressMetrics {
    /// Total number of QCs formed (successfully aggregated).
    qcs_formed_total: AtomicU64,

    /// Total number of votes observed (valid, epoch-correct votes accepted).
    votes_observed_total: AtomicU64,

    /// Approximate count of votes observed in the current view.
    /// This is a best-effort gauge that is reset on view change.
    /// May have minor drift under concurrent access, which is acceptable
    /// for observability purposes.
    votes_observed_current_view: AtomicU64,

    /// Total number of view changes.
    view_changes_total: AtomicU64,

    /// Total number of leader changes.
    /// Note: In the current round-robin implementation, leader changes
    /// approximately equals view changes. This is tracked separately
    /// to support future leader selection policies.
    leader_changes_total: AtomicU64,

    // ========================================================================
    // QC Formation Latency Histogram (optional but preferred)
    // ========================================================================
    /// Count of QC formation latencies.
    qc_formation_latency_count: AtomicU64,
    /// Sum of QC formation latencies in milliseconds.
    qc_formation_latency_sum_ms: AtomicU64,
    /// QC formation latency bucket: < 100ms
    qc_formation_latency_bucket_100ms: AtomicU64,
    /// QC formation latency bucket: < 500ms
    qc_formation_latency_bucket_500ms: AtomicU64,
    /// QC formation latency bucket: < 2000ms
    qc_formation_latency_bucket_2s: AtomicU64,
    /// QC formation latency bucket: +Inf (all)
    qc_formation_latency_bucket_inf: AtomicU64,
}

/// Binary restore-catchup counters surfaced on `/metrics`.
#[derive(Debug, Default)]
pub struct RestoreCatchupMetrics {
    requests_sent: AtomicU64,
    requests_received: AtomicU64,
    responses_sent: AtomicU64,
    responses_received: AtomicU64,
    empty_responses_ignored_total: AtomicU64,
    blocks_applied: AtomicU64,
    responses_rejected: AtomicU64,
    proposals_deferred: AtomicU64,
    /// Gauge: 1 while the restored node is in bounded restore-catchup
    /// mode, 0 otherwise (including for nodes that never restored).
    /// Flips at most once per node lifetime, on the post-catchup
    /// transition in direct characterization. Current response ingress
    /// cannot clear it. This is not recovery or participation authority.
    mode_active: AtomicU64,
    /// Gauge: the local committed height at which the post-catchup
    /// transition happened, or 0 if it has not happened (yet, or this
    /// node never restored). Set exactly once; never decreases.
    mode_exited_at_height: AtomicU64,
}

/// Binary-path B14 view-timeout / view-change counters surfaced on `/metrics`.
///
/// Run 030 extends this family with per-reason crypto-verification counters
/// for inbound `TimeoutMsg` / `NewView` traffic and outbound-signing counters
/// for locally-emitted timeouts. Every new counter is a strict account of a
/// real loop event — they only increment after the corresponding action
/// occurred (verification accepted, verification rejected for the named
/// reason, signing succeeded, signing failed, view advanced because of a
/// verified TC). When the binary loop runs without a verification context
/// (single-validator / LocalMesh path), all Run 030 counters stay at zero
/// for the life of the loop, exactly as the existing B14 counters do.
#[derive(Debug, Default)]
pub struct BinaryViewTimeoutMetrics {
    view_timeouts_emitted: AtomicU64,
    inbound_timeouts_delivered: AtomicU64,
    inbound_timeouts_engine_accepted: AtomicU64,
    timeout_certificates_formed: AtomicU64,
    outbound_new_views_sent: AtomicU64,
    inbound_new_views_delivered: AtomicU64,
    inbound_new_views_engine_accepted: AtomicU64,
    view_timeout_advances: AtomicU64,
    view_timeout_decode_failures: AtomicU64,
    view_timeout_engine_rejects: AtomicU64,

    // -------------------------------------------------------------------
    // Run 030: timeout/new-view crypto verification + outbound signing.
    // -------------------------------------------------------------------
    // Inbound TimeoutMsg verification (after successful decode, before
    // `engine.on_timeout_msg`).
    inbound_timeout_verify_accepted: AtomicU64,
    inbound_timeout_verify_rejected_total: AtomicU64,
    inbound_timeout_rejected_unknown_validator: AtomicU64,
    inbound_timeout_rejected_missing_key: AtomicU64,
    inbound_timeout_rejected_wrong_suite: AtomicU64,
    inbound_timeout_rejected_unsupported_suite: AtomicU64,
    inbound_timeout_rejected_bad_signature: AtomicU64,
    inbound_timeout_rejected_duplicate: AtomicU64,
    inbound_timeout_engine_accepted: AtomicU64,
    inbound_timeout_engine_rejected: AtomicU64,
    // Inbound NewView / TimeoutCertificate verification.
    inbound_newview_verify_accepted: AtomicU64,
    inbound_newview_verify_rejected_total: AtomicU64,
    inbound_newview_rejected_missing_evidence: AtomicU64,
    inbound_newview_rejected_evidence_mismatch: AtomicU64,
    inbound_newview_rejected_duplicate_signer: AtomicU64,
    inbound_newview_rejected_mixed_view: AtomicU64,
    inbound_newview_rejected_insufficient_quorum: AtomicU64,
    inbound_newview_rejected_unknown_validator: AtomicU64,
    inbound_newview_rejected_missing_key: AtomicU64,
    inbound_newview_rejected_wrong_suite: AtomicU64,
    inbound_newview_rejected_unsupported_suite: AtomicU64,
    inbound_newview_rejected_bad_signature: AtomicU64,
    inbound_newview_rejected_high_qc_mismatch: AtomicU64,
    inbound_newview_engine_accepted: AtomicU64,
    inbound_newview_engine_rejected: AtomicU64,
    // Outbound signing.
    outbound_timeout_signing_success: AtomicU64,
    outbound_timeout_signing_failure: AtomicU64,
    // View-advance attribution: views advanced because a verified TC
    // was applied (locally formed or inbound). Subset of
    // `view_timeout_advances`.
    view_advances_due_to_verified_tc: AtomicU64,
    // Crypto verification latency (cumulative nanoseconds, plus
    // observation count) — pattern parallels `consensus_t154`'s
    // existing latency families (see `/metrics` exposition below).
    timeout_crypto_verify_latency_ns_total: AtomicU64,
    timeout_crypto_verify_latency_observations_total: AtomicU64,

    // -------------------------------------------------------------------
    // Run 420 (F3/F4/F8): inbound Proposal/Vote signature + suite
    // verification outcomes and outbound Proposal/Vote signing outcomes.
    // These are DISTINCT from the Run 418 F6 transport sender-binding
    // counter and from the engine-acceptance counters: a `*_verify_accepted`
    // is "accepted by the signature verifier", NOT "accepted by the
    // consensus engine" and NOT "committed". Rejection labels are a bounded
    // enum taxonomy, never attacker-controlled strings.
    // -------------------------------------------------------------------
    inbound_proposal_verify_accepted: AtomicU64,
    inbound_proposal_verify_rejected_total: AtomicU64,
    inbound_proposal_rejected_signer_mismatch: AtomicU64,
    inbound_proposal_rejected_unknown_validator: AtomicU64,
    inbound_proposal_rejected_missing_signature: AtomicU64,
    inbound_proposal_rejected_missing_key: AtomicU64,
    inbound_proposal_rejected_unsupported_suite: AtomicU64,
    inbound_proposal_rejected_wrong_suite: AtomicU64,
    inbound_proposal_rejected_bad_signature: AtomicU64,
    inbound_proposal_rejected_internal_error: AtomicU64,
    inbound_vote_verify_accepted: AtomicU64,
    inbound_vote_verify_rejected_total: AtomicU64,
    inbound_vote_rejected_signer_mismatch: AtomicU64,
    inbound_vote_rejected_unknown_validator: AtomicU64,
    inbound_vote_rejected_missing_signature: AtomicU64,
    inbound_vote_rejected_missing_key: AtomicU64,
    inbound_vote_rejected_unsupported_suite: AtomicU64,
    inbound_vote_rejected_wrong_suite: AtomicU64,
    inbound_vote_rejected_bad_signature: AtomicU64,
    inbound_vote_rejected_internal_error: AtomicU64,
    proposal_vote_crypto_verify_latency_ns_total: AtomicU64,
    proposal_vote_crypto_verify_latency_observations_total: AtomicU64,
    outbound_proposal_signing_success: AtomicU64,
    outbound_proposal_signing_failure: AtomicU64,
    outbound_vote_signing_success: AtomicU64,
    outbound_vote_signing_failure: AtomicU64,
    // Run 420 correction: typed `VerificationContextUnavailable` outcome
    // counters. Incremented when Proposal/Vote traffic is rejected (inbound)
    // or suppressed (outbound) fail-closed under
    // `ConsensusVerificationPolicy::Required` because no verification context
    // (signer / key provider / backend registry / authoritative key / chain
    // identity / suite policy) was available. These are DISTINCT from the
    // `*_verify_rejected_total` invalid/missing-signature/unsupported-suite
    // families: a missing local configuration is never mislabeled as an
    // invalid signature. Proposal vs Vote and inbound vs outbound are kept
    // distinct. Labels are bounded and carry no attacker-controlled content.
    inbound_proposal_verification_context_unavailable_total: AtomicU64,
    inbound_vote_verification_context_unavailable_total: AtomicU64,
    outbound_proposal_verification_context_unavailable_total: AtomicU64,
    outbound_vote_verification_context_unavailable_total: AtomicU64,
    // -------------------------------------------------------------------
    // Run 046: bounded exponential-backoff view-timeout pacing.
    //
    // These observe the binary-loop `ViewTimeoutBackoffState` pacer:
    //
    //   * `view_timeout_current_threshold_ticks` (gauge) — current
    //     effective threshold the pacer would fire a TimeoutMsg on,
    //     in ticks. Equals the configured base while at level 0,
    //     grows by `multiplier` per consecutive timeout, saturating
    //     at `view_timeout_max_ticks`. Reads 0 when the primitive
    //     is disabled (`view_timeout_ticks = None`).
    //   * `view_timeout_backoff_level` (gauge) — current pacer level
    //     (0 = at base). Reset to 0 on committed-height progress.
    //   * `view_timeout_backoff_resets_total` — cumulative count of
    //     resets that genuinely lowered the threshold. No-op resets
    //     (already at base) do not increment.
    //   * `view_timeout_backoff_increases_total` — cumulative count
    //     of increases that genuinely raised the threshold (or
    //     pinned at the cap on the cap-arrival transition).
    //   * `view_timeout_max_cap_hits_total` — cumulative count of
    //     cap saturations: incremented on cap-arrival and on every
    //     subsequent attempt to grow further while already capped.
    // -------------------------------------------------------------------
    view_timeout_current_threshold_ticks: AtomicU64,
    view_timeout_backoff_level: AtomicU64,
    view_timeout_backoff_resets_total: AtomicU64,
    view_timeout_backoff_increases_total: AtomicU64,
    view_timeout_max_cap_hits_total: AtomicU64,
}

impl BinaryViewTimeoutMetrics {
    pub fn new() -> Self {
        Self::default()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn set(
        &self,
        view_timeouts_emitted: u64,
        inbound_timeouts_delivered: u64,
        inbound_timeouts_engine_accepted: u64,
        timeout_certificates_formed: u64,
        outbound_new_views_sent: u64,
        inbound_new_views_delivered: u64,
        inbound_new_views_engine_accepted: u64,
        view_timeout_advances: u64,
        view_timeout_decode_failures: u64,
        view_timeout_engine_rejects: u64,
    ) {
        self.view_timeouts_emitted
            .store(view_timeouts_emitted, Ordering::Relaxed);
        self.inbound_timeouts_delivered
            .store(inbound_timeouts_delivered, Ordering::Relaxed);
        self.inbound_timeouts_engine_accepted
            .store(inbound_timeouts_engine_accepted, Ordering::Relaxed);
        self.timeout_certificates_formed
            .store(timeout_certificates_formed, Ordering::Relaxed);
        self.outbound_new_views_sent
            .store(outbound_new_views_sent, Ordering::Relaxed);
        self.inbound_new_views_delivered
            .store(inbound_new_views_delivered, Ordering::Relaxed);
        self.inbound_new_views_engine_accepted
            .store(inbound_new_views_engine_accepted, Ordering::Relaxed);
        self.view_timeout_advances
            .store(view_timeout_advances, Ordering::Relaxed);
        self.view_timeout_decode_failures
            .store(view_timeout_decode_failures, Ordering::Relaxed);
        self.view_timeout_engine_rejects
            .store(view_timeout_engine_rejects, Ordering::Relaxed);
    }

    /// Run 030: store the per-reason verification + signing counters.
    ///
    /// Kept as a separate setter (rather than extending `set`) so that
    /// callers in unrelated modules / tests that only need the original
    /// B14 counter family don't have to thread the new arguments. The
    /// binary-path loop calls both setters every time it pushes stats
    /// into `/metrics`.
    #[allow(clippy::too_many_arguments)]
    pub fn set_run030(&self, stats: &BinaryViewTimeoutRun030Snapshot) {
        self.inbound_timeout_verify_accepted
            .store(stats.inbound_timeout_verify_accepted, Ordering::Relaxed);
        self.inbound_timeout_verify_rejected_total.store(
            stats.inbound_timeout_verify_rejected_total,
            Ordering::Relaxed,
        );
        self.inbound_timeout_rejected_unknown_validator.store(
            stats.inbound_timeout_rejected_unknown_validator,
            Ordering::Relaxed,
        );
        self.inbound_timeout_rejected_missing_key.store(
            stats.inbound_timeout_rejected_missing_key,
            Ordering::Relaxed,
        );
        self.inbound_timeout_rejected_wrong_suite.store(
            stats.inbound_timeout_rejected_wrong_suite,
            Ordering::Relaxed,
        );
        self.inbound_timeout_rejected_unsupported_suite.store(
            stats.inbound_timeout_rejected_unsupported_suite,
            Ordering::Relaxed,
        );
        self.inbound_timeout_rejected_bad_signature.store(
            stats.inbound_timeout_rejected_bad_signature,
            Ordering::Relaxed,
        );
        self.inbound_timeout_rejected_duplicate
            .store(stats.inbound_timeout_rejected_duplicate, Ordering::Relaxed);
        self.inbound_timeout_engine_accepted
            .store(stats.inbound_timeout_engine_accepted, Ordering::Relaxed);
        self.inbound_timeout_engine_rejected
            .store(stats.inbound_timeout_engine_rejected, Ordering::Relaxed);
        self.inbound_newview_verify_accepted
            .store(stats.inbound_newview_verify_accepted, Ordering::Relaxed);
        self.inbound_newview_verify_rejected_total.store(
            stats.inbound_newview_verify_rejected_total,
            Ordering::Relaxed,
        );
        self.inbound_newview_rejected_missing_evidence.store(
            stats.inbound_newview_rejected_missing_evidence,
            Ordering::Relaxed,
        );
        self.inbound_newview_rejected_evidence_mismatch.store(
            stats.inbound_newview_rejected_evidence_mismatch,
            Ordering::Relaxed,
        );
        self.inbound_newview_rejected_duplicate_signer.store(
            stats.inbound_newview_rejected_duplicate_signer,
            Ordering::Relaxed,
        );
        self.inbound_newview_rejected_mixed_view.store(
            stats.inbound_newview_rejected_mixed_view,
            Ordering::Relaxed,
        );
        self.inbound_newview_rejected_insufficient_quorum.store(
            stats.inbound_newview_rejected_insufficient_quorum,
            Ordering::Relaxed,
        );
        self.inbound_newview_rejected_unknown_validator.store(
            stats.inbound_newview_rejected_unknown_validator,
            Ordering::Relaxed,
        );
        self.inbound_newview_rejected_missing_key.store(
            stats.inbound_newview_rejected_missing_key,
            Ordering::Relaxed,
        );
        self.inbound_newview_rejected_wrong_suite.store(
            stats.inbound_newview_rejected_wrong_suite,
            Ordering::Relaxed,
        );
        self.inbound_newview_rejected_unsupported_suite.store(
            stats.inbound_newview_rejected_unsupported_suite,
            Ordering::Relaxed,
        );
        self.inbound_newview_rejected_bad_signature.store(
            stats.inbound_newview_rejected_bad_signature,
            Ordering::Relaxed,
        );
        self.inbound_newview_rejected_high_qc_mismatch.store(
            stats.inbound_newview_rejected_high_qc_mismatch,
            Ordering::Relaxed,
        );
        self.inbound_newview_engine_accepted
            .store(stats.inbound_newview_engine_accepted, Ordering::Relaxed);
        self.inbound_newview_engine_rejected
            .store(stats.inbound_newview_engine_rejected, Ordering::Relaxed);
        self.outbound_timeout_signing_success
            .store(stats.outbound_timeout_signing_success, Ordering::Relaxed);
        self.outbound_timeout_signing_failure
            .store(stats.outbound_timeout_signing_failure, Ordering::Relaxed);
        self.view_advances_due_to_verified_tc
            .store(stats.view_advances_due_to_verified_tc, Ordering::Relaxed);
        self.timeout_crypto_verify_latency_ns_total.store(
            stats.timeout_crypto_verify_latency_ns_total,
            Ordering::Relaxed,
        );
        self.timeout_crypto_verify_latency_observations_total.store(
            stats.timeout_crypto_verify_latency_observations_total,
            Ordering::Relaxed,
        );
    }

    /// Run 420: store the per-message Proposal/Vote signature + suite
    /// verification counters and the outbound Proposal/Vote signing counters.
    /// Kept as a separate setter for the same additive reasons as
    /// [`set_run030`](Self::set_run030).
    pub fn set_run420(&self, stats: &BinaryViewTimeoutRun420Snapshot) {
        self.inbound_proposal_verify_accepted
            .store(stats.inbound_proposal_verify_accepted, Ordering::Relaxed);
        self.inbound_proposal_verify_rejected_total.store(
            stats.inbound_proposal_verify_rejected_total,
            Ordering::Relaxed,
        );
        self.inbound_proposal_rejected_signer_mismatch.store(
            stats.inbound_proposal_rejected_signer_mismatch,
            Ordering::Relaxed,
        );
        self.inbound_proposal_rejected_unknown_validator.store(
            stats.inbound_proposal_rejected_unknown_validator,
            Ordering::Relaxed,
        );
        self.inbound_proposal_rejected_missing_signature.store(
            stats.inbound_proposal_rejected_missing_signature,
            Ordering::Relaxed,
        );
        self.inbound_proposal_rejected_missing_key.store(
            stats.inbound_proposal_rejected_missing_key,
            Ordering::Relaxed,
        );
        self.inbound_proposal_rejected_unsupported_suite.store(
            stats.inbound_proposal_rejected_unsupported_suite,
            Ordering::Relaxed,
        );
        self.inbound_proposal_rejected_wrong_suite.store(
            stats.inbound_proposal_rejected_wrong_suite,
            Ordering::Relaxed,
        );
        self.inbound_proposal_rejected_bad_signature.store(
            stats.inbound_proposal_rejected_bad_signature,
            Ordering::Relaxed,
        );
        self.inbound_proposal_rejected_internal_error.store(
            stats.inbound_proposal_rejected_internal_error,
            Ordering::Relaxed,
        );
        self.inbound_vote_verify_accepted
            .store(stats.inbound_vote_verify_accepted, Ordering::Relaxed);
        self.inbound_vote_verify_rejected_total
            .store(stats.inbound_vote_verify_rejected_total, Ordering::Relaxed);
        self.inbound_vote_rejected_signer_mismatch.store(
            stats.inbound_vote_rejected_signer_mismatch,
            Ordering::Relaxed,
        );
        self.inbound_vote_rejected_unknown_validator.store(
            stats.inbound_vote_rejected_unknown_validator,
            Ordering::Relaxed,
        );
        self.inbound_vote_rejected_missing_signature.store(
            stats.inbound_vote_rejected_missing_signature,
            Ordering::Relaxed,
        );
        self.inbound_vote_rejected_missing_key
            .store(stats.inbound_vote_rejected_missing_key, Ordering::Relaxed);
        self.inbound_vote_rejected_unsupported_suite.store(
            stats.inbound_vote_rejected_unsupported_suite,
            Ordering::Relaxed,
        );
        self.inbound_vote_rejected_wrong_suite
            .store(stats.inbound_vote_rejected_wrong_suite, Ordering::Relaxed);
        self.inbound_vote_rejected_bad_signature
            .store(stats.inbound_vote_rejected_bad_signature, Ordering::Relaxed);
        self.inbound_vote_rejected_internal_error.store(
            stats.inbound_vote_rejected_internal_error,
            Ordering::Relaxed,
        );
        self.proposal_vote_crypto_verify_latency_ns_total.store(
            stats.proposal_vote_crypto_verify_latency_ns_total,
            Ordering::Relaxed,
        );
        self.proposal_vote_crypto_verify_latency_observations_total
            .store(
                stats.proposal_vote_crypto_verify_latency_observations_total,
                Ordering::Relaxed,
            );
        self.outbound_proposal_signing_success
            .store(stats.outbound_proposal_signing_success, Ordering::Relaxed);
        self.outbound_proposal_signing_failure
            .store(stats.outbound_proposal_signing_failure, Ordering::Relaxed);
        self.outbound_vote_signing_success
            .store(stats.outbound_vote_signing_success, Ordering::Relaxed);
        self.outbound_vote_signing_failure
            .store(stats.outbound_vote_signing_failure, Ordering::Relaxed);
        self.inbound_proposal_verification_context_unavailable_total.store(
            stats.inbound_proposal_verification_context_unavailable_total,
            Ordering::Relaxed,
        );
        self.inbound_vote_verification_context_unavailable_total.store(
            stats.inbound_vote_verification_context_unavailable_total,
            Ordering::Relaxed,
        );
        self.outbound_proposal_verification_context_unavailable_total.store(
            stats.outbound_proposal_verification_context_unavailable_total,
            Ordering::Relaxed,
        );
        self.outbound_vote_verification_context_unavailable_total.store(
            stats.outbound_vote_verification_context_unavailable_total,
            Ordering::Relaxed,
        );
    }

    /// Run 046: store the exponential-backoff pacer state. Called
    /// from the binary loop on every tick / inbound event after a
    /// pacer-state-changing call has had a chance to mutate. Reads
    /// are atomic, lock-free.
    pub fn set_run046(
        &self,
        current_threshold_ticks: u64,
        current_level: u64,
        resets_total: u64,
        increases_total: u64,
        max_cap_hits_total: u64,
    ) {
        self.view_timeout_current_threshold_ticks
            .store(current_threshold_ticks, Ordering::Relaxed);
        self.view_timeout_backoff_level
            .store(current_level, Ordering::Relaxed);
        self.view_timeout_backoff_resets_total
            .store(resets_total, Ordering::Relaxed);
        self.view_timeout_backoff_increases_total
            .store(increases_total, Ordering::Relaxed);
        self.view_timeout_max_cap_hits_total
            .store(max_cap_hits_total, Ordering::Relaxed);
    }

    pub fn format_metrics(&self) -> String {
        let mut output = String::new();
        output.push_str("\n# Binary view-timeout metrics (B14)\n");
        output.push_str(&format!(
            "qbind_consensus_view_timeouts_emitted_total {}\n",
            self.view_timeouts_emitted.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_inbound_timeouts_delivered_total {}\n",
            self.inbound_timeouts_delivered.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_inbound_timeouts_engine_accepted_total {}\n",
            self.inbound_timeouts_engine_accepted
                .load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_timeout_certificates_formed_total {}\n",
            self.timeout_certificates_formed.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_outbound_new_views_sent_total {}\n",
            self.outbound_new_views_sent.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_inbound_new_views_delivered_total {}\n",
            self.inbound_new_views_delivered.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_inbound_new_views_engine_accepted_total {}\n",
            self.inbound_new_views_engine_accepted
                .load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_view_timeout_advances_total {}\n",
            self.view_timeout_advances.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_view_timeout_decode_failures_total {}\n",
            self.view_timeout_decode_failures.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_view_timeout_engine_rejects_total {}\n",
            self.view_timeout_engine_rejects.load(Ordering::Relaxed)
        ));
        // Run 030: per-reason verification + outbound-signing exposition.
        output.push_str("\n# Binary timeout/new-view crypto verification (Run 030)\n");
        output.push_str(&format!(
            "qbind_consensus_inbound_timeout_verify_accepted_total {}\n",
            self.inbound_timeout_verify_accepted.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_inbound_timeout_verify_rejected_total {}\n",
            self.inbound_timeout_verify_rejected_total
                .load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_inbound_timeout_rejected_unknown_validator_total {}\n",
            self.inbound_timeout_rejected_unknown_validator
                .load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_inbound_timeout_rejected_missing_key_total {}\n",
            self.inbound_timeout_rejected_missing_key
                .load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_inbound_timeout_rejected_wrong_suite_total {}\n",
            self.inbound_timeout_rejected_wrong_suite
                .load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_inbound_timeout_rejected_unsupported_suite_total {}\n",
            self.inbound_timeout_rejected_unsupported_suite
                .load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_inbound_timeout_rejected_bad_signature_total {}\n",
            self.inbound_timeout_rejected_bad_signature
                .load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_inbound_timeout_rejected_duplicate_total {}\n",
            self.inbound_timeout_rejected_duplicate.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_inbound_timeout_engine_accepted_total {}\n",
            self.inbound_timeout_engine_accepted.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_inbound_timeout_engine_rejected_total {}\n",
            self.inbound_timeout_engine_rejected.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_inbound_newview_verify_accepted_total {}\n",
            self.inbound_newview_verify_accepted.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_inbound_newview_verify_rejected_total {}\n",
            self.inbound_newview_verify_rejected_total
                .load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_inbound_newview_rejected_missing_evidence_total {}\n",
            self.inbound_newview_rejected_missing_evidence
                .load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_inbound_newview_rejected_evidence_mismatch_total {}\n",
            self.inbound_newview_rejected_evidence_mismatch
                .load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_inbound_newview_rejected_duplicate_signer_total {}\n",
            self.inbound_newview_rejected_duplicate_signer
                .load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_inbound_newview_rejected_mixed_view_total {}\n",
            self.inbound_newview_rejected_mixed_view
                .load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_inbound_newview_rejected_insufficient_quorum_total {}\n",
            self.inbound_newview_rejected_insufficient_quorum
                .load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_inbound_newview_rejected_unknown_validator_total {}\n",
            self.inbound_newview_rejected_unknown_validator
                .load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_inbound_newview_rejected_missing_key_total {}\n",
            self.inbound_newview_rejected_missing_key
                .load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_inbound_newview_rejected_wrong_suite_total {}\n",
            self.inbound_newview_rejected_wrong_suite
                .load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_inbound_newview_rejected_unsupported_suite_total {}\n",
            self.inbound_newview_rejected_unsupported_suite
                .load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_inbound_newview_rejected_bad_signature_total {}\n",
            self.inbound_newview_rejected_bad_signature
                .load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_inbound_newview_rejected_high_qc_mismatch_total {}\n",
            self.inbound_newview_rejected_high_qc_mismatch
                .load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_inbound_newview_engine_accepted_total {}\n",
            self.inbound_newview_engine_accepted.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_inbound_newview_engine_rejected_total {}\n",
            self.inbound_newview_engine_rejected.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_outbound_timeout_signing_success_total {}\n",
            self.outbound_timeout_signing_success.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_outbound_timeout_signing_failure_total {}\n",
            self.outbound_timeout_signing_failure.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_view_advances_due_to_verified_tc_total {}\n",
            self.view_advances_due_to_verified_tc
                .load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_timeout_crypto_verify_latency_ns_total {}\n",
            self.timeout_crypto_verify_latency_ns_total
                .load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_timeout_crypto_verify_latency_observations_total {}\n",
            self.timeout_crypto_verify_latency_observations_total
                .load(Ordering::Relaxed)
        ));
        // Run 420: per-message Proposal/Vote signature + suite verification
        // and outbound Proposal/Vote signing exposition (F3/F4/F8).
        output.push_str("\n# Binary proposal/vote crypto verification (Run 420)\n");
        output.push_str(&format!(
            "qbind_consensus_inbound_proposal_verify_accepted_total {}\n",
            self.inbound_proposal_verify_accepted
                .load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_inbound_proposal_verify_rejected_total {}\n",
            self.inbound_proposal_verify_rejected_total
                .load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_inbound_proposal_rejected_signer_mismatch_total {}\n",
            self.inbound_proposal_rejected_signer_mismatch
                .load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_inbound_proposal_rejected_unknown_validator_total {}\n",
            self.inbound_proposal_rejected_unknown_validator
                .load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_inbound_proposal_rejected_missing_signature_total {}\n",
            self.inbound_proposal_rejected_missing_signature
                .load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_inbound_proposal_rejected_missing_key_total {}\n",
            self.inbound_proposal_rejected_missing_key
                .load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_inbound_proposal_rejected_unsupported_suite_total {}\n",
            self.inbound_proposal_rejected_unsupported_suite
                .load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_inbound_proposal_rejected_wrong_suite_total {}\n",
            self.inbound_proposal_rejected_wrong_suite
                .load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_inbound_proposal_rejected_bad_signature_total {}\n",
            self.inbound_proposal_rejected_bad_signature
                .load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_inbound_proposal_rejected_internal_error_total {}\n",
            self.inbound_proposal_rejected_internal_error
                .load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_inbound_vote_verify_accepted_total {}\n",
            self.inbound_vote_verify_accepted.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_inbound_vote_verify_rejected_total {}\n",
            self.inbound_vote_verify_rejected_total
                .load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_inbound_vote_rejected_signer_mismatch_total {}\n",
            self.inbound_vote_rejected_signer_mismatch
                .load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_inbound_vote_rejected_unknown_validator_total {}\n",
            self.inbound_vote_rejected_unknown_validator
                .load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_inbound_vote_rejected_missing_signature_total {}\n",
            self.inbound_vote_rejected_missing_signature
                .load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_inbound_vote_rejected_missing_key_total {}\n",
            self.inbound_vote_rejected_missing_key
                .load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_inbound_vote_rejected_unsupported_suite_total {}\n",
            self.inbound_vote_rejected_unsupported_suite
                .load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_inbound_vote_rejected_wrong_suite_total {}\n",
            self.inbound_vote_rejected_wrong_suite
                .load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_inbound_vote_rejected_bad_signature_total {}\n",
            self.inbound_vote_rejected_bad_signature
                .load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_inbound_vote_rejected_internal_error_total {}\n",
            self.inbound_vote_rejected_internal_error
                .load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_proposal_vote_crypto_verify_latency_ns_total {}\n",
            self.proposal_vote_crypto_verify_latency_ns_total
                .load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_proposal_vote_crypto_verify_latency_observations_total {}\n",
            self.proposal_vote_crypto_verify_latency_observations_total
                .load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_outbound_proposal_signing_success_total {}\n",
            self.outbound_proposal_signing_success
                .load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_outbound_proposal_signing_failure_total {}\n",
            self.outbound_proposal_signing_failure
                .load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_outbound_vote_signing_success_total {}\n",
            self.outbound_vote_signing_success.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_outbound_vote_signing_failure_total {}\n",
            self.outbound_vote_signing_failure.load(Ordering::Relaxed)
        ));
        // Run 420 correction: typed VerificationContextUnavailable outcome.
        output.push_str(&format!(
            "qbind_consensus_inbound_proposal_verification_context_unavailable_total {}\n",
            self.inbound_proposal_verification_context_unavailable_total
                .load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_inbound_vote_verification_context_unavailable_total {}\n",
            self.inbound_vote_verification_context_unavailable_total
                .load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_outbound_proposal_verification_context_unavailable_total {}\n",
            self.outbound_proposal_verification_context_unavailable_total
                .load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_outbound_vote_verification_context_unavailable_total {}\n",
            self.outbound_vote_verification_context_unavailable_total
                .load(Ordering::Relaxed)
        ));
        // Run 046: bounded exponential-backoff view-timeout pacing.
        output.push_str("\n# Binary view-timeout exponential-backoff pacing (Run 046)\n");
        output.push_str(&format!(
            "qbind_consensus_view_timeout_current_threshold_ticks {}\n",
            self.view_timeout_current_threshold_ticks
                .load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_view_timeout_backoff_level {}\n",
            self.view_timeout_backoff_level.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_view_timeout_backoff_resets_total {}\n",
            self.view_timeout_backoff_resets_total
                .load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_view_timeout_backoff_increases_total {}\n",
            self.view_timeout_backoff_increases_total
                .load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_consensus_view_timeout_max_cap_hits_total {}\n",
            self.view_timeout_max_cap_hits_total.load(Ordering::Relaxed)
        ));
        output
    }
}

/// Snapshot bag for [`BinaryViewTimeoutMetrics::set_run030`].
///
/// The binary-path consensus loop maintains these counters in
/// `BinaryConsensusLoopInboundStats` and pushes them through to
/// `/metrics` on every tick / inbound event. Using a struct rather
/// than a 25-arg setter keeps the call site readable and makes new
/// counters strictly additive.
#[derive(Debug, Clone, Copy, Default)]
pub struct BinaryViewTimeoutRun030Snapshot {
    pub inbound_timeout_verify_accepted: u64,
    pub inbound_timeout_verify_rejected_total: u64,
    pub inbound_timeout_rejected_unknown_validator: u64,
    pub inbound_timeout_rejected_missing_key: u64,
    pub inbound_timeout_rejected_wrong_suite: u64,
    pub inbound_timeout_rejected_unsupported_suite: u64,
    pub inbound_timeout_rejected_bad_signature: u64,
    pub inbound_timeout_rejected_duplicate: u64,
    pub inbound_timeout_engine_accepted: u64,
    pub inbound_timeout_engine_rejected: u64,
    pub inbound_newview_verify_accepted: u64,
    pub inbound_newview_verify_rejected_total: u64,
    pub inbound_newview_rejected_missing_evidence: u64,
    pub inbound_newview_rejected_evidence_mismatch: u64,
    pub inbound_newview_rejected_duplicate_signer: u64,
    pub inbound_newview_rejected_mixed_view: u64,
    pub inbound_newview_rejected_insufficient_quorum: u64,
    pub inbound_newview_rejected_unknown_validator: u64,
    pub inbound_newview_rejected_missing_key: u64,
    pub inbound_newview_rejected_wrong_suite: u64,
    pub inbound_newview_rejected_unsupported_suite: u64,
    pub inbound_newview_rejected_bad_signature: u64,
    pub inbound_newview_rejected_high_qc_mismatch: u64,
    pub inbound_newview_engine_accepted: u64,
    pub inbound_newview_engine_rejected: u64,
    pub outbound_timeout_signing_success: u64,
    pub outbound_timeout_signing_failure: u64,
    pub view_advances_due_to_verified_tc: u64,
    pub timeout_crypto_verify_latency_ns_total: u64,
    pub timeout_crypto_verify_latency_observations_total: u64,
}

/// Snapshot bag for [`BinaryViewTimeoutMetrics::set_run420`] (F3/F4/F8).
///
/// Mirrors the Run 420 Proposal/Vote signature + suite verification and
/// outbound Proposal/Vote signing counters maintained in
/// `BinaryConsensusLoopInboundStats`. Additive by design.
#[derive(Debug, Clone, Copy, Default)]
pub struct BinaryViewTimeoutRun420Snapshot {
    pub inbound_proposal_verify_accepted: u64,
    pub inbound_proposal_verify_rejected_total: u64,
    pub inbound_proposal_rejected_signer_mismatch: u64,
    pub inbound_proposal_rejected_unknown_validator: u64,
    pub inbound_proposal_rejected_missing_signature: u64,
    pub inbound_proposal_rejected_missing_key: u64,
    pub inbound_proposal_rejected_unsupported_suite: u64,
    pub inbound_proposal_rejected_wrong_suite: u64,
    pub inbound_proposal_rejected_bad_signature: u64,
    pub inbound_proposal_rejected_internal_error: u64,
    pub inbound_vote_verify_accepted: u64,
    pub inbound_vote_verify_rejected_total: u64,
    pub inbound_vote_rejected_signer_mismatch: u64,
    pub inbound_vote_rejected_unknown_validator: u64,
    pub inbound_vote_rejected_missing_signature: u64,
    pub inbound_vote_rejected_missing_key: u64,
    pub inbound_vote_rejected_unsupported_suite: u64,
    pub inbound_vote_rejected_wrong_suite: u64,
    pub inbound_vote_rejected_bad_signature: u64,
    pub inbound_vote_rejected_internal_error: u64,
    pub proposal_vote_crypto_verify_latency_ns_total: u64,
    pub proposal_vote_crypto_verify_latency_observations_total: u64,
    pub outbound_proposal_signing_success: u64,
    pub outbound_proposal_signing_failure: u64,
    pub outbound_vote_signing_success: u64,
    pub outbound_vote_signing_failure: u64,
    pub inbound_proposal_verification_context_unavailable_total: u64,
    pub inbound_vote_verification_context_unavailable_total: u64,
    pub outbound_proposal_verification_context_unavailable_total: u64,
    pub outbound_vote_verification_context_unavailable_total: u64,
}

impl RestoreCatchupMetrics {
    pub fn new() -> Self {
        Self::default()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn set(
        &self,
        requests_sent: u64,
        requests_received: u64,
        responses_sent: u64,
        responses_received: u64,
        empty_responses_ignored_total: u64,
        blocks_applied: u64,
        responses_rejected: u64,
        proposals_deferred: u64,
        mode_active: u64,
        mode_exited_at_height: u64,
    ) {
        self.requests_sent.store(requests_sent, Ordering::Relaxed);
        self.requests_received
            .store(requests_received, Ordering::Relaxed);
        self.responses_sent.store(responses_sent, Ordering::Relaxed);
        self.responses_received
            .store(responses_received, Ordering::Relaxed);
        self.empty_responses_ignored_total
            .store(empty_responses_ignored_total, Ordering::Relaxed);
        self.blocks_applied.store(blocks_applied, Ordering::Relaxed);
        self.responses_rejected
            .store(responses_rejected, Ordering::Relaxed);
        self.proposals_deferred
            .store(proposals_deferred, Ordering::Relaxed);
        self.mode_active.store(mode_active, Ordering::Relaxed);
        self.mode_exited_at_height
            .store(mode_exited_at_height, Ordering::Relaxed);
    }

    pub fn format_metrics(&self) -> String {
        let mut output = String::new();
        output.push_str("\n# Restore catchup metrics\n");
        output.push_str(&format!(
            "qbind_restore_catchup_requests_sent_total {}\n",
            self.requests_sent.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_restore_catchup_requests_received_total {}\n",
            self.requests_received.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_restore_catchup_responses_sent_total {}\n",
            self.responses_sent.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_restore_catchup_responses_received_total {}\n",
            self.responses_received.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_restore_catchup_empty_responses_ignored_total {}\n",
            self.empty_responses_ignored_total.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_restore_catchup_blocks_applied_total {}\n",
            self.blocks_applied.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_restore_catchup_responses_rejected_total {}\n",
            self.responses_rejected.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_restore_catchup_proposals_deferred_total {}\n",
            self.proposals_deferred.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_restore_catchup_mode_active {}\n",
            self.mode_active.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_restore_catchup_mode_exited_at_height {}\n",
            self.mode_exited_at_height.load(Ordering::Relaxed)
        ));
        output
    }
}

/// Live committed consensus anchor surfaced on `/metrics`.
#[derive(Debug, Default)]
pub struct ConsensusCommittedAnchorMetrics {
    height: AtomicU64,
    block_id: RwLock<Option<[u8; 32]>>,
}

impl ConsensusCommittedAnchorMetrics {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_anchor(&self, height: u64, block_id: [u8; 32]) {
        self.height.store(height, Ordering::Relaxed);
        *self
            .block_id
            .write()
            .expect("committed anchor metrics RwLock poisoned") = Some(block_id);
    }

    pub fn height(&self) -> u64 {
        self.height.load(Ordering::Relaxed)
    }

    pub fn block_id(&self) -> Option<[u8; 32]> {
        *self
            .block_id
            .read()
            .expect("committed anchor metrics RwLock poisoned")
    }

    pub fn format_metrics(&self) -> String {
        let mut output = String::new();
        output.push_str("\n# Consensus committed anchor metrics\n");
        output.push_str(&format!(
            "qbind_consensus_committed_height {}\n",
            self.height()
        ));
        if let Some(block_id) = self.block_id() {
            output.push_str(&format!(
                "qbind_consensus_committed_block_info{{block_id=\"{}\"}} 1\n",
                hex::encode(block_id)
            ));
        } else {
            output.push_str("qbind_consensus_committed_block_info{block_id=\"none\"} 0\n");
        }
        output
    }
}

impl ConsensusProgressMetrics {
    /// Create a new metrics instance with all counters at zero.
    pub fn new() -> Self {
        Self::default()
    }

    // ========================================================================
    // QC Formation
    // ========================================================================

    /// Increment the QC formed counter.
    ///
    /// Call this exactly once per QC that is actually used by the engine
    /// (not for every deserialized QC).
    pub fn inc_qcs_formed(&self) {
        self.qcs_formed_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Get the total number of QCs formed.
    pub fn qcs_formed_total(&self) -> u64 {
        self.qcs_formed_total.load(Ordering::Relaxed)
    }

    // ========================================================================
    // Vote Observation
    // ========================================================================

    /// Increment the total votes observed counter.
    ///
    /// Call this when a valid, epoch-correct, suite-correct vote is accepted.
    pub fn inc_votes_observed(&self) {
        self.votes_observed_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Get the total number of votes observed.
    pub fn votes_observed_total(&self) -> u64 {
        self.votes_observed_total.load(Ordering::Relaxed)
    }

    /// Increment the current view votes counter.
    ///
    /// Call this when a vote for the current view is accepted.
    pub fn inc_votes_current_view(&self) {
        self.votes_observed_current_view
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Get the approximate count of votes in the current view.
    ///
    /// Note: This is a best-effort gauge. Under concurrent access during
    /// view transitions, this value may be slightly stale. This is acceptable
    /// for observability purposes.
    pub fn votes_observed_current_view(&self) -> u64 {
        self.votes_observed_current_view.load(Ordering::Relaxed)
    }

    /// Reset the current view votes counter.
    ///
    /// Call this when the engine advances to a new view.
    pub fn reset_votes_current_view(&self) {
        self.votes_observed_current_view.store(0, Ordering::Relaxed);
    }

    // ========================================================================
    // View / Leader Changes
    // ========================================================================

    /// Increment the view changes counter.
    ///
    /// Call this on each actual view change.
    pub fn inc_view_changes(&self) {
        self.view_changes_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Get the total number of view changes.
    pub fn view_changes_total(&self) -> u64 {
        self.view_changes_total.load(Ordering::Relaxed)
    }

    /// Increment the leader changes counter.
    ///
    /// Call this when the leader changes (new view has a different leader).
    /// In the current round-robin implementation, this equals view changes.
    pub fn inc_leader_changes(&self) {
        self.leader_changes_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Get the total number of leader changes.
    pub fn leader_changes_total(&self) -> u64 {
        self.leader_changes_total.load(Ordering::Relaxed)
    }

    // ========================================================================
    // QC Formation Latency Histogram
    // ========================================================================

    /// Record a QC formation latency.
    ///
    /// This tracks the time from view start to QC formation.
    pub fn record_qc_formation_latency(&self, duration: std::time::Duration) {
        // Safely convert u128 to u64, capping at u64::MAX to prevent silent overflow
        let millis = duration.as_millis().min(u64::MAX as u128) as u64;

        // Increment count and sum
        self.qc_formation_latency_count
            .fetch_add(1, Ordering::Relaxed);
        self.qc_formation_latency_sum_ms
            .fetch_add(millis, Ordering::Relaxed);

        // Update histogram buckets (cumulative)
        self.qc_formation_latency_bucket_inf
            .fetch_add(1, Ordering::Relaxed);

        if millis < 2000 {
            self.qc_formation_latency_bucket_2s
                .fetch_add(1, Ordering::Relaxed);
        }
        if millis < 500 {
            self.qc_formation_latency_bucket_500ms
                .fetch_add(1, Ordering::Relaxed);
        }
        if millis < 100 {
            self.qc_formation_latency_bucket_100ms
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Get QC formation latency count.
    pub fn qc_formation_latency_count(&self) -> u64 {
        self.qc_formation_latency_count.load(Ordering::Relaxed)
    }

    /// Get QC formation latency sum in milliseconds.
    pub fn qc_formation_latency_sum_ms(&self) -> u64 {
        self.qc_formation_latency_sum_ms.load(Ordering::Relaxed)
    }

    /// Get QC formation latency bucket counts.
    ///
    /// Returns (under_100ms, under_500ms, under_2s, inf).
    pub fn qc_formation_latency_buckets(&self) -> (u64, u64, u64, u64) {
        (
            self.qc_formation_latency_bucket_100ms
                .load(Ordering::Relaxed),
            self.qc_formation_latency_bucket_500ms
                .load(Ordering::Relaxed),
            self.qc_formation_latency_bucket_2s.load(Ordering::Relaxed),
            self.qc_formation_latency_bucket_inf.load(Ordering::Relaxed),
        )
    }

    /// Format consensus progress metrics as Prometheus-style output.
    pub fn format_metrics(&self) -> String {
        let mut output = String::new();
        output.push_str("\n# Consensus progress metrics (T127)\n");

        // QC formation
        output.push_str(&format!(
            "qbind_consensus_qcs_formed_total {}\n",
            self.qcs_formed_total()
        ));

        // Vote observation
        output.push_str(&format!(
            "qbind_consensus_votes_observed_total {}\n",
            self.votes_observed_total()
        ));
        output.push_str(&format!(
            "qbind_consensus_votes_observed_current_view {}\n",
            self.votes_observed_current_view()
        ));

        // View/leader changes
        output.push_str(&format!(
            "qbind_consensus_view_changes_total {}\n",
            self.view_changes_total()
        ));
        output.push_str(&format!(
            "qbind_consensus_leader_changes_total {}\n",
            self.leader_changes_total()
        ));

        // QC formation latency histogram
        let count = self.qc_formation_latency_count();
        let sum = self.qc_formation_latency_sum_ms();
        let (b100, b500, b2s, binf) = self.qc_formation_latency_buckets();

        output.push_str(&format!(
            "qbind_consensus_qc_formation_latency_ms_count {}\n",
            count
        ));
        output.push_str(&format!(
            "qbind_consensus_qc_formation_latency_ms_sum {}\n",
            sum
        ));
        output.push_str(&format!(
            "qbind_consensus_qc_formation_latency_ms_bucket{{le=\"100\"}} {}\n",
            b100
        ));
        output.push_str(&format!(
            "qbind_consensus_qc_formation_latency_ms_bucket{{le=\"500\"}} {}\n",
            b500
        ));
        output.push_str(&format!(
            "qbind_consensus_qc_formation_latency_ms_bucket{{le=\"2000\"}} {}\n",
            b2s
        ));
        output.push_str(&format!(
            "qbind_consensus_qc_formation_latency_ms_bucket{{le=\"+Inf\"}} {}\n",
            binf
        ));

        output
    }
}

// Implement ConsensusProgressRecorder for ConsensusProgressMetrics
// This allows ConsensusProgressMetrics to be used as the metrics callback
// in the consensus engine (T127).
impl qbind_consensus::ConsensusProgressRecorder for ConsensusProgressMetrics {
    fn record_qc_formed(&self) {
        self.inc_qcs_formed();
    }

    fn record_qc_formed_with_latency(&self, latency: std::time::Duration) {
        self.inc_qcs_formed();
        self.record_qc_formation_latency(latency);
    }

    fn record_vote_observed(&self, is_for_current_view: bool) {
        self.inc_votes_observed();
        if is_for_current_view {
            self.inc_votes_current_view();
        }
    }

    fn record_view_change(&self, _from_view: u64, _to_view: u64) {
        self.inc_view_changes();
    }

    fn record_leader_change(&self) {
        self.inc_leader_changes();
    }

    fn reset_current_view_votes(&self) {
        self.reset_votes_current_view();
    }
}

// ============================================================================
// ValidatorVoteMetrics - Per-Validator Vote Tracking (T128)
// ============================================================================

/// Per-validator vote counters.
///
/// This struct holds atomic counters for a single validator's vote activity.
///
/// # Thread Safety
///
/// Both fields are atomic and can be updated independently. When reading both
/// values, note that `votes_total` may increment while `last_vote_view` stays
/// the same (if the vote is for a lower view than previously seen). This is
/// intentional: `votes_total` counts all valid votes, while `last_vote_view`
/// is monotonically increasing and represents the highest view voted for.
#[derive(Debug, Default)]
pub struct ValidatorVoteCounters {
    /// Total number of valid votes seen from this validator.
    pub votes_total: AtomicU64,
    /// The last view number where we recorded a valid vote from this validator.
    /// This value only increases (monotonic) and represents the highest view
    /// this validator has voted for.
    pub last_vote_view: AtomicU64,
}

impl ValidatorVoteCounters {
    /// Create new counters initialized to zero.
    pub fn new() -> Self {
        Self::default()
    }
}

/// Maximum number of validators to track individually (T128).
///
/// This is set to accommodate typical validator set sizes. Validators beyond
/// this limit will not be tracked individually.
pub const MAX_TRACKED_VALIDATORS: usize = 256;

/// Per-validator vote metrics (T128).
///
/// This struct tracks per-validator vote participation:
/// - Total votes seen from each validator
/// - Last view where each validator voted
///
/// # Design Notes
///
/// - Uses `RwLock<HashMap<ValidatorId, ValidatorVoteCounters>>` for thread-safe access
/// - Bounded to `MAX_TRACKED_VALIDATORS` to prevent unbounded memory growth
/// - Only tracks valid, epoch-correct votes (rejected votes are not counted)
///
/// # Thread Safety
///
/// All operations are thread-safe using RwLock for the validator map and atomic
/// operations for individual counters. The read path acquires a read lock,
/// while writes acquire a write lock only when inserting new validators.
///
/// # Prometheus-style naming
///
/// Output format in `format_metrics()`:
/// ```text
/// qbind_consensus_validator_votes_total{validator="1"} 123
/// qbind_consensus_validator_last_vote_view{validator="1"} 456
/// ```
#[derive(Debug)]
pub struct ValidatorVoteMetrics {
    /// Per-validator counters, keyed by ValidatorId.
    validators: RwLock<HashMap<ValidatorId, ValidatorVoteCounters>>,
    /// Number of validators that exceeded the tracking limit.
    overflow_count: AtomicU64,
}

impl Default for ValidatorVoteMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl ValidatorVoteMetrics {
    /// Create a new ValidatorVoteMetrics instance.
    pub fn new() -> Self {
        ValidatorVoteMetrics {
            validators: RwLock::new(HashMap::new()),
            overflow_count: AtomicU64::new(0),
        }
    }

    /// Ensure a validator entry exists, returning true if the validator is tracked.
    fn ensure_validator_entry(&self, validator_id: ValidatorId) -> bool {
        // Fast path: check if validator already exists
        {
            let validators = match self.validators.read() {
                Ok(v) => v,
                Err(_) => return false,
            };
            if validators.contains_key(&validator_id) {
                return true;
            }
        }

        // Slow path: try to insert
        let mut validators = match self.validators.write() {
            Ok(v) => v,
            Err(_) => return false,
        };

        // Double-check after acquiring write lock
        if validators.contains_key(&validator_id) {
            return true;
        }

        // Check capacity
        if validators.len() >= MAX_TRACKED_VALIDATORS {
            self.overflow_count.fetch_add(1, Ordering::Relaxed);
            return false;
        }

        validators.insert(validator_id, ValidatorVoteCounters::new());
        true
    }

    /// Record a vote from a validator.
    ///
    /// This increments the validator's total vote count and updates their
    /// last_vote_view if the new view is higher than the previous one.
    ///
    /// # Arguments
    ///
    /// * `validator_id` - The validator who cast the vote
    /// * `view` - The view number of the vote
    pub fn on_validator_vote(&self, validator_id: ValidatorId, view: u64) {
        if self.ensure_validator_entry(validator_id) {
            let validators = match self.validators.read() {
                Ok(v) => v,
                Err(_) => return,
            };
            if let Some(counters) = validators.get(&validator_id) {
                // Increment total votes
                counters.votes_total.fetch_add(1, Ordering::Relaxed);

                // Update last_vote_view if this view is higher (monotonic update)
                // Use compare-and-swap loop to ensure monotonicity
                loop {
                    let current = counters.last_vote_view.load(Ordering::Relaxed);
                    if view <= current {
                        break; // New view is not higher, don't update
                    }
                    match counters.last_vote_view.compare_exchange_weak(
                        current,
                        view,
                        Ordering::Relaxed,
                        Ordering::Relaxed,
                    ) {
                        Ok(_) => break,     // Successfully updated
                        Err(_) => continue, // Another thread updated, retry
                    }
                }
            }
        }
    }

    /// Get the total vote count for a specific validator.
    pub fn validator_votes_total(&self, validator_id: ValidatorId) -> Option<u64> {
        let validators = self.validators.read().ok()?;
        let counters = validators.get(&validator_id)?;
        Some(counters.votes_total.load(Ordering::Relaxed))
    }

    /// Get the last vote view for a specific validator.
    pub fn validator_last_vote_view(&self, validator_id: ValidatorId) -> Option<u64> {
        let validators = self.validators.read().ok()?;
        let counters = validators.get(&validator_id)?;
        Some(counters.last_vote_view.load(Ordering::Relaxed))
    }

    /// Get the number of tracked validators.
    pub fn tracked_validator_count(&self) -> usize {
        self.validators.read().map(|v| v.len()).unwrap_or(0)
    }

    /// Get the number of validators that exceeded the tracking limit.
    pub fn overflow_count(&self) -> u64 {
        self.overflow_count.load(Ordering::Relaxed)
    }

    /// Compute the view lag for a specific validator (T129).
    ///
    /// Returns `max(0, highest_seen_view - last_vote_view)` for the validator.
    ///
    /// # Arguments
    ///
    /// * `validator_id` - The validator to compute lag for
    /// * `highest_seen_view` - The highest view seen across the network
    ///
    /// # Returns
    ///
    /// * `Some(lag)` if the validator is tracked (has at least one recorded vote)
    /// * `None` if the validator is not tracked
    ///
    /// # Note
    ///
    /// Validators must have at least one vote recorded to be tracked. Untracked
    /// validators (those who have never voted) return `None`, not `highest_seen_view`.
    pub fn validator_view_lag(
        &self,
        validator_id: ValidatorId,
        highest_seen_view: u64,
    ) -> Option<u64> {
        let validators = self.validators.read().ok()?;
        let counters = validators.get(&validator_id)?;
        let last_vote_view = counters.last_vote_view.load(Ordering::Relaxed);
        Some(highest_seen_view.saturating_sub(last_vote_view))
    }

    /// Get all per-validator view lags given the highest seen view (T129).
    ///
    /// Returns a Vec of (ValidatorId, lag) pairs for all tracked validators.
    /// Only validators with at least one recorded vote are included.
    ///
    /// # Note
    ///
    /// Untracked validators (those who have never voted) are not included in the
    /// returned Vec. To check for validators that should have voted but haven't,
    /// compare against the known validator set separately.
    pub fn all_validator_view_lags(&self, highest_seen_view: u64) -> Vec<(ValidatorId, u64)> {
        let validators = match self.validators.read() {
            Ok(v) => v,
            Err(_) => return Vec::new(),
        };

        let mut lags = Vec::with_capacity(validators.len());
        for (validator_id, counters) in validators.iter() {
            let last_vote_view = counters.last_vote_view.load(Ordering::Relaxed);
            let lag = highest_seen_view.saturating_sub(last_vote_view);
            lags.push((*validator_id, lag));
        }
        lags
    }

    /// Format per-validator metrics as Prometheus-style output.
    pub fn format_metrics(&self) -> String {
        let mut output = String::new();
        output.push_str("\n# Per-validator vote metrics (T128)\n");

        let validators = match self.validators.read() {
            Ok(v) => v,
            Err(_) => return output,
        };

        // Sort validator IDs for deterministic output
        let mut validator_ids: Vec<_> = validators.keys().copied().collect();
        validator_ids.sort_by_key(|v| v.0);

        for validator_id in validator_ids {
            if let Some(counters) = validators.get(&validator_id) {
                let votes_total = counters.votes_total.load(Ordering::Relaxed);
                let last_vote_view = counters.last_vote_view.load(Ordering::Relaxed);

                // Only output if there's been at least one vote.
                // We check votes_total rather than last_vote_view because:
                // - votes_total is the authoritative count of recorded votes
                // - last_vote_view could theoretically be 0 for a real vote at view 0
                // - This avoids outputting entries for validators that were added
                //   to the map but never had a vote recorded (shouldn't happen normally)
                if votes_total > 0 {
                    output.push_str(&format!(
                        "qbind_consensus_validator_votes_total{{validator=\"{}\"}} {}\n",
                        validator_id.0, votes_total
                    ));
                    output.push_str(&format!(
                        "qbind_consensus_validator_last_vote_view{{validator=\"{}\"}} {}\n",
                        validator_id.0, last_vote_view
                    ));
                }
            }
        }

        // Output overflow count if any
        let overflow = self.overflow_count.load(Ordering::Relaxed);
        if overflow > 0 {
            output.push_str(&format!(
                "qbind_consensus_validator_overflow_count {}\n",
                overflow
            ));
        }

        output
    }

    /// Format per-validator metrics including view lag (T129).
    ///
    /// This method extends `format_metrics()` to include per-validator view lag
    /// computed using the provided highest_seen_view.
    ///
    /// # Output Format
    ///
    /// ```text
    /// qbind_consensus_validator_votes_total{validator="1"} 123
    /// qbind_consensus_validator_last_vote_view{validator="1"} 456
    /// qbind_consensus_validator_view_lag{validator="1"} 10
    /// ```
    ///
    /// # Convention for Validators with No Votes
    ///
    /// Validators with no recorded votes yet (votes_total == 0) are not output.
    /// This maintains consistency with the existing behavior where we only output
    /// validators that have actually voted.
    pub fn format_metrics_with_view_lag(&self, highest_seen_view: u64) -> String {
        let mut output = String::new();
        output.push_str("\n# Per-validator vote metrics (T128, T129)\n");

        let validators = match self.validators.read() {
            Ok(v) => v,
            Err(_) => return output,
        };

        // Sort validator IDs for deterministic output
        let mut validator_ids: Vec<_> = validators.keys().copied().collect();
        validator_ids.sort_by_key(|v| v.0);

        for validator_id in validator_ids {
            if let Some(counters) = validators.get(&validator_id) {
                let votes_total = counters.votes_total.load(Ordering::Relaxed);
                let last_vote_view = counters.last_vote_view.load(Ordering::Relaxed);

                // Only output if there's been at least one vote.
                if votes_total > 0 {
                    output.push_str(&format!(
                        "qbind_consensus_validator_votes_total{{validator=\"{}\"}} {}\n",
                        validator_id.0, votes_total
                    ));
                    output.push_str(&format!(
                        "qbind_consensus_validator_last_vote_view{{validator=\"{}\"}} {}\n",
                        validator_id.0, last_vote_view
                    ));
                    // Per-validator view lag (T129)
                    let view_lag = highest_seen_view.saturating_sub(last_vote_view);
                    output.push_str(&format!(
                        "qbind_consensus_validator_view_lag{{validator=\"{}\"}} {}\n",
                        validator_id.0, view_lag
                    ));
                }
            }
        }

        // Output overflow count if any
        let overflow = self.overflow_count.load(Ordering::Relaxed);
        if overflow > 0 {
            output.push_str(&format!(
                "qbind_consensus_validator_overflow_count {}\n",
                overflow
            ));
        }

        output
    }
}

// Implement ValidatorVoteRecorder for ValidatorVoteMetrics (T128)
// This allows ValidatorVoteMetrics to be used as the callback for per-validator
// vote tracking in the consensus engine.
impl qbind_consensus::ValidatorVoteRecorder for ValidatorVoteMetrics {
    fn on_validator_vote(&self, validator_id: ValidatorId, view: u64) {
        ValidatorVoteMetrics::on_validator_vote(self, validator_id, view);
    }
}

// ============================================================================
// ValidatorEquivocationMetrics - Per-Validator Equivocation Tracking (T129)
// ============================================================================

/// Per-validator counters for equivocation tracking.
#[derive(Debug, Default)]
struct ValidatorEquivocationCounters {
    /// Total number of equivocation events from this validator.
    equivocations_total: AtomicU64,
    /// Whether this validator has ever equivocated (1 = true, 0 = false).
    /// This is a gauge-style metric that remains 1 once set.
    equivocating: AtomicU64,
}

/// Per-validator equivocation metrics (T129).
///
/// This struct tracks per-validator equivocation events:
/// - Total equivocation events per validator
/// - Whether each validator has ever equivocated (boolean gauge)
///
/// # Design Notes
///
/// - Uses `RwLock<HashMap<ValidatorId, ValidatorEquivocationCounters>>` for thread-safe access
/// - Bounded to `MAX_TRACKED_VALIDATORS` to prevent unbounded memory growth
/// - Only tracks validators that have at least one recorded equivocation
///
/// # Thread Safety
///
/// All operations are thread-safe using RwLock for the validator map and atomic
/// operations for individual counters.
///
/// # Prometheus-style naming
///
/// Output format in `format_metrics()`:
/// ```text
/// qbind_consensus_validator_equivocations_total{validator="1"} 2
/// qbind_consensus_validator_equivocating{validator="1"} 1
/// ```
#[derive(Debug)]
pub struct ValidatorEquivocationMetrics {
    /// Per-validator counters, keyed by ValidatorId.
    validators: RwLock<HashMap<ValidatorId, ValidatorEquivocationCounters>>,
    /// Number of validators that exceeded the tracking limit.
    overflow_count: AtomicU64,
}

impl Default for ValidatorEquivocationMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl ValidatorEquivocationMetrics {
    /// Create a new ValidatorEquivocationMetrics instance.
    pub fn new() -> Self {
        ValidatorEquivocationMetrics {
            validators: RwLock::new(HashMap::new()),
            overflow_count: AtomicU64::new(0),
        }
    }

    /// Ensure a validator entry exists, returning true if the validator is tracked.
    fn ensure_validator_entry(&self, validator_id: ValidatorId) -> bool {
        // Fast path: check if validator already exists
        {
            let validators = match self.validators.read() {
                Ok(v) => v,
                Err(_) => return false,
            };
            if validators.contains_key(&validator_id) {
                return true;
            }
        }

        // Slow path: try to insert
        let mut validators = match self.validators.write() {
            Ok(v) => v,
            Err(_) => return false,
        };

        // Double-check after acquiring write lock
        if validators.contains_key(&validator_id) {
            return true;
        }

        // Check capacity
        if validators.len() >= MAX_TRACKED_VALIDATORS {
            self.overflow_count.fetch_add(1, Ordering::Relaxed);
            return false;
        }

        validators.insert(validator_id, ValidatorEquivocationCounters::default());
        true
    }

    /// Record an equivocation event from a validator.
    ///
    /// This increments the validator's equivocation count and marks them as equivocating.
    ///
    /// # Arguments
    ///
    /// * `validator_id` - The validator who equivocated
    /// * `_view` - The view number where equivocation occurred (currently unused but may
    ///   be used for future per-view tracking)
    pub fn on_validator_equivocation(&self, validator_id: ValidatorId, _view: u64) {
        if self.ensure_validator_entry(validator_id) {
            let validators = match self.validators.read() {
                Ok(v) => v,
                Err(_) => return,
            };
            if let Some(counters) = validators.get(&validator_id) {
                // Increment equivocation counter
                counters.equivocations_total.fetch_add(1, Ordering::Relaxed);

                // Mark as equivocating (idempotent - stays 1 once set)
                counters.equivocating.store(1, Ordering::Relaxed);
            }
        }
    }

    /// Get the total equivocation count for a specific validator.
    pub fn validator_equivocations_total(&self, validator_id: ValidatorId) -> Option<u64> {
        let validators = self.validators.read().ok()?;
        let counters = validators.get(&validator_id)?;
        Some(counters.equivocations_total.load(Ordering::Relaxed))
    }

    /// Get whether a validator has equivocated (1 = true, 0 = false).
    pub fn validator_equivocating(&self, validator_id: ValidatorId) -> Option<u64> {
        let validators = self.validators.read().ok()?;
        let counters = validators.get(&validator_id)?;
        Some(counters.equivocating.load(Ordering::Relaxed))
    }

    /// Get the number of tracked validators (those who have equivocated).
    pub fn tracked_validator_count(&self) -> usize {
        self.validators.read().map(|v| v.len()).unwrap_or(0)
    }

    /// Get the number of validators that exceeded the tracking limit.
    pub fn overflow_count(&self) -> u64 {
        self.overflow_count.load(Ordering::Relaxed)
    }

    /// Format per-validator equivocation metrics as Prometheus-style output.
    pub fn format_metrics(&self) -> String {
        let mut output = String::new();
        output.push_str("\n# Per-validator equivocation metrics (T129)\n");

        let validators = match self.validators.read() {
            Ok(v) => v,
            Err(_) => return output,
        };

        // Sort validator IDs for deterministic output
        let mut validator_ids: Vec<_> = validators.keys().copied().collect();
        validator_ids.sort_by_key(|v| v.0);

        for validator_id in validator_ids {
            if let Some(counters) = validators.get(&validator_id) {
                let equivocations_total = counters.equivocations_total.load(Ordering::Relaxed);
                let equivocating = counters.equivocating.load(Ordering::Relaxed);

                // Only output if there's been at least one equivocation
                if equivocations_total > 0 {
                    output.push_str(&format!(
                        "qbind_consensus_validator_equivocations_total{{validator=\"{}\"}} {}\n",
                        validator_id.0, equivocations_total
                    ));
                    output.push_str(&format!(
                        "qbind_consensus_validator_equivocating{{validator=\"{}\"}} {}\n",
                        validator_id.0, equivocating
                    ));
                }
            }
        }

        // Output overflow count if any
        let overflow = self.overflow_count.load(Ordering::Relaxed);
        if overflow > 0 {
            output.push_str(&format!(
                "qbind_consensus_validator_equivocation_overflow_count {}\n",
                overflow
            ));
        }

        output
    }
}

// Implement ValidatorEquivocationRecorder for ValidatorEquivocationMetrics (T129)
// This allows ValidatorEquivocationMetrics to be used as the callback for per-validator
// equivocation tracking in the consensus engine.
impl qbind_consensus::ValidatorEquivocationRecorder for ValidatorEquivocationMetrics {
    fn on_validator_equivocation(&self, validator_id: ValidatorId, view: u64) {
        ValidatorEquivocationMetrics::on_validator_equivocation(self, validator_id, view);
    }
}

// ============================================================================
// ViewLagMetrics - View Lag Gauge (T128)
// ============================================================================

/// View lag gauge metric (T128).
///
/// Tracks the difference between the highest view seen by this node
/// and the current view. This helps identify nodes that are lagging
/// behind the network.
///
/// # Definition
///
/// `view_lag = max(0, highest_seen_view - current_view)`
///
/// # Thread Safety
///
/// All operations use atomic operations with relaxed ordering.
#[derive(Debug, Default)]
pub struct ViewLagMetrics {
    /// The current view of this node.
    current_view: AtomicU64,
    /// The highest view number seen in any QC or proposal.
    highest_seen_view: AtomicU64,
}

impl ViewLagMetrics {
    /// Create a new ViewLagMetrics instance.
    pub fn new() -> Self {
        Self::default()
    }

    /// Update the current view.
    pub fn set_current_view(&self, view: u64) {
        self.current_view.store(view, Ordering::Relaxed);
    }

    /// Get the current view.
    pub fn current_view(&self) -> u64 {
        self.current_view.load(Ordering::Relaxed)
    }

    /// Update the highest seen view (monotonic - only increases).
    ///
    /// This should be called when processing a QC or proposal with a view
    /// higher than the current highest seen view.
    pub fn update_highest_seen_view(&self, view: u64) {
        // Use compare-and-swap loop to ensure monotonicity
        loop {
            let current = self.highest_seen_view.load(Ordering::Relaxed);
            if view <= current {
                break; // New view is not higher, don't update
            }
            match self.highest_seen_view.compare_exchange_weak(
                current,
                view,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,     // Successfully updated
                Err(_) => continue, // Another thread updated, retry
            }
        }
    }

    /// Get the highest seen view.
    pub fn highest_seen_view(&self) -> u64 {
        self.highest_seen_view.load(Ordering::Relaxed)
    }

    /// Get the current view lag.
    ///
    /// Returns `highest_seen_view - current_view` if positive, otherwise 0.
    pub fn view_lag(&self) -> u64 {
        let current = self.current_view.load(Ordering::Relaxed);
        let highest = self.highest_seen_view.load(Ordering::Relaxed);
        highest.saturating_sub(current)
    }

    /// Format view lag metrics as Prometheus-style output.
    pub fn format_metrics(&self) -> String {
        let mut output = String::new();
        output.push_str("\n# View lag metrics (T128)\n");
        output.push_str(&format!(
            "qbind_consensus_current_view {}\n",
            self.current_view()
        ));
        output.push_str(&format!(
            "qbind_consensus_highest_seen_view {}\n",
            self.highest_seen_view()
        ));
        output.push_str(&format!("qbind_consensus_view_lag {}\n", self.view_lag()));
        output
    }
}

// ============================================================================
// T154 Metrics - DevNet Performance & Observability Baseline
// ============================================================================

// ============================================================================
// ConsensusT154Metrics - Consensus-level metrics for T154
// ============================================================================

/// Metrics for consensus-level observability (T154).
///
/// Tracks:
/// - Proposals total (accepted/rejected)
/// - Votes total (accepted/invalid)
/// - Timeouts total
/// - Current view number (gauge)
///
/// # Thread Safety
///
/// All counters use `AtomicU64` with relaxed ordering for performance.
#[derive(Debug, Default)]
pub struct ConsensusT154Metrics {
    /// Total proposals received that were accepted.
    proposals_accepted: AtomicU64,
    /// Total proposals received that were rejected.
    proposals_rejected: AtomicU64,
    /// Total votes received that were accepted.
    votes_accepted: AtomicU64,
    /// Total votes received that were invalid.
    votes_invalid: AtomicU64,
    /// Total timeout messages processed.
    timeouts_total: AtomicU64,
    /// Current view number (gauge).
    view_number: AtomicU64,
}

impl ConsensusT154Metrics {
    /// Create a new metrics instance with all counters at zero.
    pub fn new() -> Self {
        Self::default()
    }

    /// Increment accepted proposals counter.
    pub fn inc_proposal_accepted(&self) {
        self.proposals_accepted.fetch_add(1, Ordering::Relaxed);
    }

    /// Increment rejected proposals counter.
    pub fn inc_proposal_rejected(&self) {
        self.proposals_rejected.fetch_add(1, Ordering::Relaxed);
    }

    /// Get total accepted proposals.
    pub fn proposals_accepted(&self) -> u64 {
        self.proposals_accepted.load(Ordering::Relaxed)
    }

    /// Get total rejected proposals.
    pub fn proposals_rejected(&self) -> u64 {
        self.proposals_rejected.load(Ordering::Relaxed)
    }

    /// Increment accepted votes counter.
    pub fn inc_vote_accepted(&self) {
        self.votes_accepted.fetch_add(1, Ordering::Relaxed);
    }

    /// Increment invalid votes counter.
    pub fn inc_vote_invalid(&self) {
        self.votes_invalid.fetch_add(1, Ordering::Relaxed);
    }

    /// Get total accepted votes.
    pub fn votes_accepted(&self) -> u64 {
        self.votes_accepted.load(Ordering::Relaxed)
    }

    /// Get total invalid votes.
    pub fn votes_invalid(&self) -> u64 {
        self.votes_invalid.load(Ordering::Relaxed)
    }

    /// Increment timeouts counter.
    pub fn inc_timeout(&self) {
        self.timeouts_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Get total timeouts.
    pub fn timeouts_total(&self) -> u64 {
        self.timeouts_total.load(Ordering::Relaxed)
    }

    /// Set current view number.
    pub fn set_view_number(&self, view: u64) {
        self.view_number.store(view, Ordering::Relaxed);
    }

    /// Get current view number.
    pub fn view_number(&self) -> u64 {
        self.view_number.load(Ordering::Relaxed)
    }

    /// Format consensus T154 metrics as Prometheus-style output.
    pub fn format_metrics(&self) -> String {
        let mut output = String::new();
        output.push_str("\n# Consensus metrics (T154)\n");
        output.push_str(&format!(
            "qbind_consensus_proposals_total{{result=\"accepted\"}} {}\n",
            self.proposals_accepted()
        ));
        output.push_str(&format!(
            "qbind_consensus_proposals_total{{result=\"rejected\"}} {}\n",
            self.proposals_rejected()
        ));
        output.push_str(&format!(
            "qbind_consensus_votes_total{{result=\"accepted\"}} {}\n",
            self.votes_accepted()
        ));
        output.push_str(&format!(
            "qbind_consensus_votes_total{{result=\"invalid\"}} {}\n",
            self.votes_invalid()
        ));
        output.push_str(&format!(
            "qbind_consensus_timeouts_total {}\n",
            self.timeouts_total()
        ));
        output.push_str(&format!(
            "qbind_consensus_view_number {}\n",
            self.view_number()
        ));
        output
    }
}

// ============================================================================
// MempoolMetrics - Mempool metrics for T154
// ============================================================================

/// Metrics for mempool observability (T154).
///
/// Tracks:
/// - Current mempool size (gauge)
/// - Total transactions inserted
/// - Total transactions rejected (by reason)
/// - Total transactions committed (removed on commit)
///
/// # Security Note
///
/// No transaction contents, sender addresses, or nonces are exposed
/// in these metrics. Only aggregate counts are tracked.
///
/// # Thread Safety
///
/// All counters use `AtomicU64` with relaxed ordering for performance.
#[derive(Debug, Default)]
pub struct MempoolMetrics {
    /// Current number of transactions in the mempool (gauge).
    size: AtomicU64,
    /// Total transactions inserted successfully.
    inserted_total: AtomicU64,
    /// Total transactions rejected due to mempool full.
    rejected_full: AtomicU64,
    /// Total transactions rejected due to invalid signature.
    rejected_invalid_sig: AtomicU64,
    /// Total transactions rejected due to invalid nonce.
    rejected_invalid_nonce: AtomicU64,
    /// Total transactions rejected for other reasons.
    rejected_other: AtomicU64,
    /// Total transactions committed (removed from mempool).
    committed_total: AtomicU64,
    /// Total transactions evicted due to low priority (T169).
    evicted_low_priority_total: AtomicU64,
    /// Whether fee-based priority is enabled (gauge: 0/1) (T169).
    priority_enabled: AtomicU64,
}

impl MempoolMetrics {
    /// Create a new metrics instance with all counters at zero.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the current mempool size.
    pub fn set_size(&self, size: u64) {
        self.size.store(size, Ordering::Relaxed);
    }

    /// Get the current mempool size.
    pub fn size(&self) -> u64 {
        self.size.load(Ordering::Relaxed)
    }

    /// Increment inserted counter.
    pub fn inc_inserted(&self) {
        self.inserted_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Get total inserted transactions.
    pub fn inserted_total(&self) -> u64 {
        self.inserted_total.load(Ordering::Relaxed)
    }

    /// Increment rejected counter by reason.
    pub fn inc_rejected(&self, reason: MempoolRejectReason) {
        match reason {
            MempoolRejectReason::Full => {
                self.rejected_full.fetch_add(1, Ordering::Relaxed);
            }
            MempoolRejectReason::InvalidSignature => {
                self.rejected_invalid_sig.fetch_add(1, Ordering::Relaxed);
            }
            MempoolRejectReason::InvalidNonce => {
                self.rejected_invalid_nonce.fetch_add(1, Ordering::Relaxed);
            }
            MempoolRejectReason::LowPriority => {
                // We use inc_evicted_low_priority for evictions, but for rejection
                // of new tx due to low priority, we can either use rejected_other
                // or add a new counter if needed.
                // T169 suggests qbind_mempool_evicted_low_priority_total for evictions.
                // For "reject new tx because it's lower than existing", we use this.
                self.rejected_other.fetch_add(1, Ordering::Relaxed);
            }
            MempoolRejectReason::Other => {
                self.rejected_other.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Get rejected count by reason.
    pub fn rejected_by_reason(&self, reason: MempoolRejectReason) -> u64 {
        match reason {
            MempoolRejectReason::Full => self.rejected_full.load(Ordering::Relaxed),
            MempoolRejectReason::InvalidSignature => {
                self.rejected_invalid_sig.load(Ordering::Relaxed)
            }
            MempoolRejectReason::InvalidNonce => {
                self.rejected_invalid_nonce.load(Ordering::Relaxed)
            }
            MempoolRejectReason::LowPriority => self.rejected_other.load(Ordering::Relaxed),
            MempoolRejectReason::Other => self.rejected_other.load(Ordering::Relaxed),
        }
    }

    /// Get total rejected transactions.
    pub fn rejected_total(&self) -> u64 {
        self.rejected_full.load(Ordering::Relaxed)
            + self.rejected_invalid_sig.load(Ordering::Relaxed)
            + self.rejected_invalid_nonce.load(Ordering::Relaxed)
            + self.rejected_other.load(Ordering::Relaxed)
    }

    /// Increment committed counter.
    pub fn inc_committed(&self) {
        self.committed_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Increment evicted_low_priority_total counter (T169).
    pub fn inc_evicted_low_priority(&self) {
        self.evicted_low_priority_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Set whether fee-priority is enabled (T169).
    pub fn set_priority_enabled(&self, enabled: bool) {
        self.priority_enabled
            .store(if enabled { 1 } else { 0 }, Ordering::Relaxed);
    }

    /// Get total evicted due to low priority (T169).
    pub fn evicted_low_priority_total(&self) -> u64 {
        self.evicted_low_priority_total.load(Ordering::Relaxed)
    }

    /// Get priority enabled status (T169).
    pub fn priority_enabled(&self) -> bool {
        self.priority_enabled.load(Ordering::Relaxed) == 1
    }

    /// Increment committed counter by amount.
    pub fn add_committed(&self, count: u64) {
        self.committed_total.fetch_add(count, Ordering::Relaxed);
    }

    /// Get total committed transactions.
    pub fn committed_total(&self) -> u64 {
        self.committed_total.load(Ordering::Relaxed)
    }

    /// Format mempool metrics as Prometheus-style output.
    pub fn format_metrics(&self) -> String {
        let mut output = String::new();
        output.push_str("\n# Mempool metrics (T154)\n");
        output.push_str(&format!("qbind_mempool_txs_total {}\n", self.size()));
        output.push_str(&format!(
            "qbind_mempool_inserted_total {}\n",
            self.inserted_total()
        ));
        output.push_str(&format!(
            "qbind_mempool_rejected_total{{reason=\"full\"}} {}\n",
            self.rejected_by_reason(MempoolRejectReason::Full)
        ));
        output.push_str(&format!(
            "qbind_mempool_rejected_total{{reason=\"invalid_signature\"}} {}\n",
            self.rejected_by_reason(MempoolRejectReason::InvalidSignature)
        ));
        output.push_str(&format!(
            "qbind_mempool_rejected_total{{reason=\"invalid_nonce\"}} {}\n",
            self.rejected_by_reason(MempoolRejectReason::InvalidNonce)
        ));
        output.push_str(&format!(
            "qbind_mempool_rejected_total{{reason=\"other\"}} {}\n",
            self.rejected_by_reason(MempoolRejectReason::Other)
        ));
        output.push_str(&format!(
            "qbind_mempool_committed_total {}\n",
            self.committed_total()
        ));
        output
    }
}

/// Reason for mempool rejection (T154).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MempoolRejectReason {
    /// Mempool is at capacity.
    Full,
    /// Transaction signature is invalid.
    InvalidSignature,
    /// Transaction nonce is invalid.
    InvalidNonce,
    /// Transaction priority too low (T169).
    LowPriority,
    /// Other rejection reason.
    Other,
}

// ============================================================================
// ExecutionMetrics - Execution metrics for T154
// ============================================================================

/// Metrics for execution layer observability (T154).
///
/// Tracks:
/// - Total transactions applied
/// - Block apply latency histogram
/// - Execution errors by reason
///
/// # Security Note
///
/// No transaction contents, state data, or specific error details
/// are exposed in these metrics. Only aggregate counts are tracked.
///
/// # Thread Safety
///
/// All counters use `AtomicU64` with relaxed ordering for performance.
#[derive(Debug, Default)]
pub struct ExecutionMetrics {
    /// Total transactions applied successfully.
    txs_applied_total: AtomicU64,
    /// Total blocks applied.
    blocks_applied_total: AtomicU64,
    /// Sum of block apply times in milliseconds.
    block_apply_time_ms_sum: AtomicU64,
    /// Block apply time bucket: < 1ms.
    block_apply_bucket_1ms: AtomicU64,
    /// Block apply time bucket: < 10ms.
    block_apply_bucket_10ms: AtomicU64,
    /// Block apply time bucket: < 100ms.
    block_apply_bucket_100ms: AtomicU64,
    /// Block apply time bucket: >= 100ms.
    block_apply_bucket_over_100ms: AtomicU64,
    /// Total execution errors: nonce mismatch.
    errors_nonce_mismatch: AtomicU64,
    /// Total execution errors: other.
    errors_other: AtomicU64,

    // ========================================================================
    // T155: Async execution pipeline metrics
    // ========================================================================
    /// Current execution queue length (gauge) - T155.
    queue_len: AtomicU64,
    /// Number of times submit_block failed due to queue full - T155.
    queue_full_total: AtomicU64,
    /// Number of worker restarts (if worker panics/fails) - T155.
    worker_restarts_total: AtomicU64,

    // ========================================================================
    // T157: Stage A parallel execution metrics
    // ========================================================================
    /// Number of workers active for the last block (gauge) - T157.
    parallel_workers_active: AtomicU64,
    /// Total sender partitions observed (sum for histogram) - T157.
    parallel_sender_partitions_sum: AtomicU64,
    /// Sender partitions bucket: < 4 senders.
    parallel_sender_partitions_bucket_4: AtomicU64,
    /// Sender partitions bucket: < 16 senders.
    parallel_sender_partitions_bucket_16: AtomicU64,
    /// Sender partitions bucket: < 64 senders.
    parallel_sender_partitions_bucket_64: AtomicU64,
    /// Sender partitions bucket: >= 64 senders.
    parallel_sender_partitions_bucket_over_64: AtomicU64,
    /// Parallel block execution time sum in milliseconds - T157.
    parallel_block_time_ms_sum: AtomicU64,
    /// Parallel execution time bucket: < 1ms.
    parallel_block_bucket_1ms: AtomicU64,
    /// Parallel execution time bucket: < 10ms.
    parallel_block_bucket_10ms: AtomicU64,
    /// Parallel execution time bucket: < 100ms.
    parallel_block_bucket_100ms: AtomicU64,
    /// Parallel execution time bucket: >= 100ms.
    parallel_block_bucket_over_100ms: AtomicU64,
    /// Times we intentionally fell back to sequential - T157.
    parallel_fallback_total: AtomicU64,

    // ========================================================================
    // T187: Stage B parallel execution metrics
    // ========================================================================
    /// Stage B enabled gauge (0 or 1) - T187.
    stage_b_enabled: AtomicU64,
    /// Stage B blocks executed in parallel mode - T187.
    stage_b_blocks_parallel: AtomicU64,
    /// Stage B blocks executed in fallback mode - T187.
    stage_b_blocks_fallback: AtomicU64,
    /// Stage B mismatch/internal error count - T187.
    stage_b_mismatch_total: AtomicU64,
    /// Stage B levels histogram: < 4 levels.
    stage_b_levels_bucket_4: AtomicU64,
    /// Stage B levels histogram: < 16 levels.
    stage_b_levels_bucket_16: AtomicU64,
    /// Stage B levels histogram: < 64 levels.
    stage_b_levels_bucket_64: AtomicU64,
    /// Stage B levels histogram: >= 64 levels.
    stage_b_levels_bucket_over_64: AtomicU64,
    /// Stage B parallel execution time sum in milliseconds - T187.
    stage_b_parallel_time_ms_sum: AtomicU64,
    /// Stage B execution time bucket: < 1ms.
    stage_b_parallel_bucket_1ms: AtomicU64,
    /// Stage B execution time bucket: < 10ms.
    stage_b_parallel_bucket_10ms: AtomicU64,
    /// Stage B execution time bucket: < 100ms.
    stage_b_parallel_bucket_100ms: AtomicU64,
    /// Stage B execution time bucket: >= 100ms.
    stage_b_parallel_bucket_over_100ms: AtomicU64,
}

impl ExecutionMetrics {
    /// Create a new metrics instance with all counters at zero.
    pub fn new() -> Self {
        Self::default()
    }

    /// Increment applied transactions counter.
    pub fn add_txs_applied(&self, count: u64) {
        self.txs_applied_total.fetch_add(count, Ordering::Relaxed);
    }

    /// Get total applied transactions.
    pub fn txs_applied_total(&self) -> u64 {
        self.txs_applied_total.load(Ordering::Relaxed)
    }

    /// Record a block application with its duration.
    pub fn record_block_apply(&self, duration: std::time::Duration) {
        self.blocks_applied_total.fetch_add(1, Ordering::Relaxed);
        let millis = duration.as_millis() as u64;
        self.block_apply_time_ms_sum
            .fetch_add(millis, Ordering::Relaxed);

        if millis < 1 {
            self.block_apply_bucket_1ms.fetch_add(1, Ordering::Relaxed);
        } else if millis < 10 {
            self.block_apply_bucket_10ms.fetch_add(1, Ordering::Relaxed);
        } else if millis < 100 {
            self.block_apply_bucket_100ms
                .fetch_add(1, Ordering::Relaxed);
        } else {
            self.block_apply_bucket_over_100ms
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Get total blocks applied.
    pub fn blocks_applied_total(&self) -> u64 {
        self.blocks_applied_total.load(Ordering::Relaxed)
    }

    /// Get block apply time sum in milliseconds.
    pub fn block_apply_time_ms_sum(&self) -> u64 {
        self.block_apply_time_ms_sum.load(Ordering::Relaxed)
    }

    /// Get block apply latency buckets.
    pub fn block_apply_buckets(&self) -> (u64, u64, u64, u64) {
        (
            self.block_apply_bucket_1ms.load(Ordering::Relaxed),
            self.block_apply_bucket_10ms.load(Ordering::Relaxed),
            self.block_apply_bucket_100ms.load(Ordering::Relaxed),
            self.block_apply_bucket_over_100ms.load(Ordering::Relaxed),
        )
    }

    /// Increment error counter by reason.
    pub fn inc_error(&self, reason: ExecutionErrorReason) {
        match reason {
            ExecutionErrorReason::NonceMismatch => {
                self.errors_nonce_mismatch.fetch_add(1, Ordering::Relaxed);
            }
            ExecutionErrorReason::Other => {
                self.errors_other.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Get error count by reason.
    pub fn errors_by_reason(&self, reason: ExecutionErrorReason) -> u64 {
        match reason {
            ExecutionErrorReason::NonceMismatch => {
                self.errors_nonce_mismatch.load(Ordering::Relaxed)
            }
            ExecutionErrorReason::Other => self.errors_other.load(Ordering::Relaxed),
        }
    }

    /// Get total errors.
    pub fn errors_total(&self) -> u64 {
        self.errors_nonce_mismatch.load(Ordering::Relaxed)
            + self.errors_other.load(Ordering::Relaxed)
    }

    // ========================================================================
    // T155: Async execution pipeline metrics
    // ========================================================================

    /// Set the current execution queue length (T155).
    pub fn set_queue_len(&self, len: u64) {
        self.queue_len.store(len, Ordering::Relaxed);
    }

    /// Get the current execution queue length (T155).
    pub fn queue_len(&self) -> u64 {
        self.queue_len.load(Ordering::Relaxed)
    }

    /// Increment queue full counter (T155).
    ///
    /// Call this when submit_block fails due to queue being full.
    pub fn inc_queue_full(&self) {
        self.queue_full_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Get the total queue full count (T155).
    pub fn queue_full_total(&self) -> u64 {
        self.queue_full_total.load(Ordering::Relaxed)
    }

    /// Increment worker restart counter (T155).
    ///
    /// Call this if the execution worker is restarted due to panic or failure.
    pub fn inc_worker_restart(&self) {
        self.worker_restarts_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Get the total worker restart count (T155).
    pub fn worker_restarts_total(&self) -> u64 {
        self.worker_restarts_total.load(Ordering::Relaxed)
    }

    // ========================================================================
    // T157: Stage A parallel execution metrics
    // ========================================================================

    /// Set the number of parallel workers active for the current block (T157).
    pub fn set_parallel_workers_active(&self, workers: usize) {
        self.parallel_workers_active
            .store(workers as u64, Ordering::Relaxed);
    }

    /// Get the number of parallel workers active (T157).
    pub fn parallel_workers_active(&self) -> u64 {
        self.parallel_workers_active.load(Ordering::Relaxed)
    }

    /// Record sender partition count for a block (T157).
    ///
    /// This records the number of distinct senders in a block for histogram tracking.
    pub fn record_sender_partitions(&self, num_senders: usize) {
        let count = num_senders as u64;
        self.parallel_sender_partitions_sum
            .fetch_add(count, Ordering::Relaxed);

        if num_senders < 4 {
            self.parallel_sender_partitions_bucket_4
                .fetch_add(1, Ordering::Relaxed);
        } else if num_senders < 16 {
            self.parallel_sender_partitions_bucket_16
                .fetch_add(1, Ordering::Relaxed);
        } else if num_senders < 64 {
            self.parallel_sender_partitions_bucket_64
                .fetch_add(1, Ordering::Relaxed);
        } else {
            self.parallel_sender_partitions_bucket_over_64
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Get sender partition histogram buckets (T157).
    pub fn sender_partitions_buckets(&self) -> (u64, u64, u64, u64) {
        (
            self.parallel_sender_partitions_bucket_4
                .load(Ordering::Relaxed),
            self.parallel_sender_partitions_bucket_16
                .load(Ordering::Relaxed),
            self.parallel_sender_partitions_bucket_64
                .load(Ordering::Relaxed),
            self.parallel_sender_partitions_bucket_over_64
                .load(Ordering::Relaxed),
        )
    }

    /// Get sender partition sum (T157).
    pub fn sender_partitions_sum(&self) -> u64 {
        self.parallel_sender_partitions_sum.load(Ordering::Relaxed)
    }

    /// Record parallel block execution time (T157).
    pub fn record_parallel_block_time(&self, duration: std::time::Duration) {
        let millis = duration.as_millis() as u64;
        self.parallel_block_time_ms_sum
            .fetch_add(millis, Ordering::Relaxed);

        if millis < 1 {
            self.parallel_block_bucket_1ms
                .fetch_add(1, Ordering::Relaxed);
        } else if millis < 10 {
            self.parallel_block_bucket_10ms
                .fetch_add(1, Ordering::Relaxed);
        } else if millis < 100 {
            self.parallel_block_bucket_100ms
                .fetch_add(1, Ordering::Relaxed);
        } else {
            self.parallel_block_bucket_over_100ms
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Get parallel block time sum in milliseconds (T157).
    pub fn parallel_block_time_ms_sum(&self) -> u64 {
        self.parallel_block_time_ms_sum.load(Ordering::Relaxed)
    }

    /// Get parallel block time histogram buckets (T157).
    pub fn parallel_block_buckets(&self) -> (u64, u64, u64, u64) {
        (
            self.parallel_block_bucket_1ms.load(Ordering::Relaxed),
            self.parallel_block_bucket_10ms.load(Ordering::Relaxed),
            self.parallel_block_bucket_100ms.load(Ordering::Relaxed),
            self.parallel_block_bucket_over_100ms
                .load(Ordering::Relaxed),
        )
    }

    /// Increment parallel fallback counter (T157).
    ///
    /// Call this when execution falls back to sequential due to low sender count.
    pub fn inc_parallel_fallback(&self) {
        self.parallel_fallback_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Get total parallel fallbacks (T157).
    pub fn parallel_fallback_total(&self) -> u64 {
        self.parallel_fallback_total.load(Ordering::Relaxed)
    }

    // ========================================================================
    // T187: Stage B parallel execution metrics
    // ========================================================================

    /// Set the Stage B enabled gauge (T187).
    ///
    /// Call this on service creation to indicate Stage B status.
    pub fn set_stage_b_enabled(&self, enabled: bool) {
        self.stage_b_enabled
            .store(if enabled { 1 } else { 0 }, Ordering::Relaxed);
    }

    /// Get Stage B enabled status (T187).
    pub fn stage_b_enabled(&self) -> u64 {
        self.stage_b_enabled.load(Ordering::Relaxed)
    }

    /// Increment Stage B parallel blocks counter (T187).
    ///
    /// Call this when Stage B path runs successfully.
    pub fn inc_stage_b_parallel(&self) {
        self.stage_b_blocks_parallel.fetch_add(1, Ordering::Relaxed);
    }

    /// Get Stage B parallel blocks count (T187).
    pub fn stage_b_blocks_parallel(&self) -> u64 {
        self.stage_b_blocks_parallel.load(Ordering::Relaxed)
    }

    /// Increment Stage B fallback blocks counter (T187).
    ///
    /// Call this when Stage B path encounters an error and falls back to sequential.
    pub fn inc_stage_b_fallback(&self) {
        self.stage_b_blocks_fallback.fetch_add(1, Ordering::Relaxed);
    }

    /// Get Stage B fallback blocks count (T187).
    pub fn stage_b_blocks_fallback(&self) -> u64 {
        self.stage_b_blocks_fallback.load(Ordering::Relaxed)
    }

    /// Increment Stage B mismatch counter (T187).
    ///
    /// Call this when Stage B encounters an internal mismatch or unexpected violation.
    pub fn inc_stage_b_mismatch(&self) {
        self.stage_b_mismatch_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Get Stage B mismatch count (T187).
    pub fn stage_b_mismatch_total(&self) -> u64 {
        self.stage_b_mismatch_total.load(Ordering::Relaxed)
    }

    /// Record Stage B schedule levels (T187).
    ///
    /// Records the number of levels in the parallel schedule for histogram tracking.
    pub fn record_stage_b_levels(&self, level_count: usize) {
        if level_count < 4 {
            self.stage_b_levels_bucket_4.fetch_add(1, Ordering::Relaxed);
        } else if level_count < 16 {
            self.stage_b_levels_bucket_16
                .fetch_add(1, Ordering::Relaxed);
        } else if level_count < 64 {
            self.stage_b_levels_bucket_64
                .fetch_add(1, Ordering::Relaxed);
        } else {
            self.stage_b_levels_bucket_over_64
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Get Stage B levels histogram buckets (T187).
    pub fn stage_b_levels_buckets(&self) -> (u64, u64, u64, u64) {
        (
            self.stage_b_levels_bucket_4.load(Ordering::Relaxed),
            self.stage_b_levels_bucket_16.load(Ordering::Relaxed),
            self.stage_b_levels_bucket_64.load(Ordering::Relaxed),
            self.stage_b_levels_bucket_over_64.load(Ordering::Relaxed),
        )
    }

    /// Record Stage B parallel execution time (T187).
    pub fn record_stage_b_parallel_time(&self, duration: std::time::Duration) {
        let millis = duration.as_millis() as u64;
        self.stage_b_parallel_time_ms_sum
            .fetch_add(millis, Ordering::Relaxed);

        if millis < 1 {
            self.stage_b_parallel_bucket_1ms
                .fetch_add(1, Ordering::Relaxed);
        } else if millis < 10 {
            self.stage_b_parallel_bucket_10ms
                .fetch_add(1, Ordering::Relaxed);
        } else if millis < 100 {
            self.stage_b_parallel_bucket_100ms
                .fetch_add(1, Ordering::Relaxed);
        } else {
            self.stage_b_parallel_bucket_over_100ms
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Get Stage B parallel time sum in milliseconds (T187).
    pub fn stage_b_parallel_time_ms_sum(&self) -> u64 {
        self.stage_b_parallel_time_ms_sum.load(Ordering::Relaxed)
    }

    /// Get Stage B parallel time histogram buckets (T187).
    pub fn stage_b_parallel_buckets(&self) -> (u64, u64, u64, u64) {
        (
            self.stage_b_parallel_bucket_1ms.load(Ordering::Relaxed),
            self.stage_b_parallel_bucket_10ms.load(Ordering::Relaxed),
            self.stage_b_parallel_bucket_100ms.load(Ordering::Relaxed),
            self.stage_b_parallel_bucket_over_100ms
                .load(Ordering::Relaxed),
        )
    }

    /// Format execution metrics as Prometheus-style output.
    pub fn format_metrics(&self) -> String {
        let mut output = String::new();
        output.push_str("\n# Execution metrics (T154/T155)\n");
        output.push_str(&format!(
            "qbind_execution_txs_applied_total {}\n",
            self.txs_applied_total()
        ));
        output.push_str(&format!(
            "qbind_execution_block_apply_seconds_count {}\n",
            self.blocks_applied_total()
        ));
        output.push_str(&format!(
            "qbind_execution_block_apply_seconds_sum {}\n",
            self.block_apply_time_ms_sum() as f64 / 1000.0
        ));

        let (b1, b10, b100, over) = self.block_apply_buckets();
        // Cumulative histogram buckets
        output.push_str(&format!(
            "qbind_execution_block_apply_seconds_bucket{{le=\"0.001\"}} {}\n",
            b1
        ));
        output.push_str(&format!(
            "qbind_execution_block_apply_seconds_bucket{{le=\"0.01\"}} {}\n",
            b1 + b10
        ));
        output.push_str(&format!(
            "qbind_execution_block_apply_seconds_bucket{{le=\"0.1\"}} {}\n",
            b1 + b10 + b100
        ));
        output.push_str(&format!(
            "qbind_execution_block_apply_seconds_bucket{{le=\"+Inf\"}} {}\n",
            b1 + b10 + b100 + over
        ));

        output.push_str(&format!(
            "qbind_execution_errors_total{{reason=\"nonce_mismatch\"}} {}\n",
            self.errors_by_reason(ExecutionErrorReason::NonceMismatch)
        ));
        output.push_str(&format!(
            "qbind_execution_errors_total{{reason=\"other\"}} {}\n",
            self.errors_by_reason(ExecutionErrorReason::Other)
        ));

        // T155: Async execution pipeline metrics
        output.push_str(&format!("qbind_execution_queue_len {}\n", self.queue_len()));
        output.push_str(&format!(
            "qbind_execution_queue_full_total {}\n",
            self.queue_full_total()
        ));
        output.push_str(&format!(
            "qbind_execution_worker_restarts_total {}\n",
            self.worker_restarts_total()
        ));

        // T157: Parallel execution metrics
        output.push_str("\n# T157: Stage A parallel execution metrics\n");
        output.push_str(&format!(
            "qbind_execution_parallel_workers_active {}\n",
            self.parallel_workers_active()
        ));

        // Sender partitions histogram
        let (sp4, sp16, sp64, sp_over) = self.sender_partitions_buckets();
        let sp_total = sp4 + sp16 + sp64 + sp_over;
        output.push_str(&format!(
            "qbind_execution_parallel_sender_partitions_bucket{{le=\"4\"}} {}\n",
            sp4
        ));
        output.push_str(&format!(
            "qbind_execution_parallel_sender_partitions_bucket{{le=\"16\"}} {}\n",
            sp4 + sp16
        ));
        output.push_str(&format!(
            "qbind_execution_parallel_sender_partitions_bucket{{le=\"64\"}} {}\n",
            sp4 + sp16 + sp64
        ));
        output.push_str(&format!(
            "qbind_execution_parallel_sender_partitions_bucket{{le=\"+Inf\"}} {}\n",
            sp_total
        ));
        output.push_str(&format!(
            "qbind_execution_parallel_sender_partitions_sum {}\n",
            self.sender_partitions_sum()
        ));
        output.push_str(&format!(
            "qbind_execution_parallel_sender_partitions_count {}\n",
            sp_total
        ));

        // Parallel block time histogram
        let (pb1, pb10, pb100, pb_over) = self.parallel_block_buckets();
        let pb_total = pb1 + pb10 + pb100 + pb_over;
        output.push_str(&format!(
            "qbind_execution_block_parallel_seconds_bucket{{le=\"0.001\"}} {}\n",
            pb1
        ));
        output.push_str(&format!(
            "qbind_execution_block_parallel_seconds_bucket{{le=\"0.01\"}} {}\n",
            pb1 + pb10
        ));
        output.push_str(&format!(
            "qbind_execution_block_parallel_seconds_bucket{{le=\"0.1\"}} {}\n",
            pb1 + pb10 + pb100
        ));
        output.push_str(&format!(
            "qbind_execution_block_parallel_seconds_bucket{{le=\"+Inf\"}} {}\n",
            pb_total
        ));
        output.push_str(&format!(
            "qbind_execution_block_parallel_seconds_sum {}\n",
            self.parallel_block_time_ms_sum() as f64 / 1000.0
        ));
        output.push_str(&format!(
            "qbind_execution_block_parallel_seconds_count {}\n",
            pb_total
        ));

        output.push_str(&format!(
            "qbind_execution_parallel_fallback_total {}\n",
            self.parallel_fallback_total()
        ));

        // T187: Stage B parallel execution metrics
        output.push_str("\n# T187: Stage B parallel execution metrics\n");
        output.push_str(&format!(
            "qbind_execution_stage_b_enabled {}\n",
            self.stage_b_enabled()
        ));
        output.push_str(&format!(
            "qbind_execution_stage_b_blocks_total{{mode=\"parallel\"}} {}\n",
            self.stage_b_blocks_parallel()
        ));
        output.push_str(&format!(
            "qbind_execution_stage_b_blocks_total{{mode=\"fallback\"}} {}\n",
            self.stage_b_blocks_fallback()
        ));
        output.push_str(&format!(
            "qbind_execution_stage_b_mismatch_total {}\n",
            self.stage_b_mismatch_total()
        ));

        // Stage B levels histogram
        let (sb4, sb16, sb64, sb_over) = self.stage_b_levels_buckets();
        let sb_total = sb4 + sb16 + sb64 + sb_over;
        output.push_str(&format!(
            "qbind_execution_stage_b_levels_histogram_bucket{{le=\"4\"}} {}\n",
            sb4
        ));
        output.push_str(&format!(
            "qbind_execution_stage_b_levels_histogram_bucket{{le=\"16\"}} {}\n",
            sb4 + sb16
        ));
        output.push_str(&format!(
            "qbind_execution_stage_b_levels_histogram_bucket{{le=\"64\"}} {}\n",
            sb4 + sb16 + sb64
        ));
        output.push_str(&format!(
            "qbind_execution_stage_b_levels_histogram_bucket{{le=\"+Inf\"}} {}\n",
            sb_total
        ));

        // Stage B parallel time histogram
        let (sbt1, sbt10, sbt100, sbt_over) = self.stage_b_parallel_buckets();
        let sbt_total = sbt1 + sbt10 + sbt100 + sbt_over;
        output.push_str(&format!(
            "qbind_execution_stage_b_parallel_seconds_bucket{{le=\"0.001\"}} {}\n",
            sbt1
        ));
        output.push_str(&format!(
            "qbind_execution_stage_b_parallel_seconds_bucket{{le=\"0.01\"}} {}\n",
            sbt1 + sbt10
        ));
        output.push_str(&format!(
            "qbind_execution_stage_b_parallel_seconds_bucket{{le=\"0.1\"}} {}\n",
            sbt1 + sbt10 + sbt100
        ));
        output.push_str(&format!(
            "qbind_execution_stage_b_parallel_seconds_bucket{{le=\"+Inf\"}} {}\n",
            sbt_total
        ));
        output.push_str(&format!(
            "qbind_execution_stage_b_parallel_seconds_sum {}\n",
            self.stage_b_parallel_time_ms_sum() as f64 / 1000.0
        ));
        output.push_str(&format!(
            "qbind_execution_stage_b_parallel_seconds_count {}\n",
            sbt_total
        ));

        output
    }
}

/// Reason for execution error (T154).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutionErrorReason {
    /// Nonce mismatch error.
    NonceMismatch,
    /// Other execution error.
    Other,
}

// ============================================================================
// SignerKeystoreMetrics - Signer and keystore metrics for T154
// ============================================================================

/// Metrics for signer and keystore observability (T154).
///
/// Tracks:
/// - Sign requests by kind (proposal/vote/timeout)
/// - Sign failures
/// - Keystore load success/failure by backend
///
/// # Security Note
///
/// No secrets, key IDs, passphrases, or key material are exposed
/// in these metrics. Only aggregate counts are tracked.
///
/// # Thread Safety
///
/// All counters use `AtomicU64` with relaxed ordering for performance.
#[derive(Debug, Default)]
pub struct SignerKeystoreMetrics {
    /// Sign requests for proposals.
    sign_requests_proposal: AtomicU64,
    /// Sign requests for votes.
    sign_requests_vote: AtomicU64,
    /// Sign requests for timeouts.
    sign_requests_timeout: AtomicU64,
    /// Total sign failures.
    sign_failures_total: AtomicU64,
    /// Keystore load success: PlainFs backend.
    keystore_load_success_plainfs: AtomicU64,
    /// Keystore load success: EncryptedFsV1 backend.
    keystore_load_success_encrypted: AtomicU64,
    /// Keystore load failure: PlainFs backend.
    keystore_load_failure_plainfs: AtomicU64,
    /// Keystore load failure: EncryptedFsV1 backend.
    keystore_load_failure_encrypted: AtomicU64,
}

impl SignerKeystoreMetrics {
    /// Create a new metrics instance with all counters at zero.
    pub fn new() -> Self {
        Self::default()
    }

    /// Increment sign request counter by kind.
    pub fn inc_sign_request(&self, kind: SignRequestKind) {
        match kind {
            SignRequestKind::Proposal => {
                self.sign_requests_proposal.fetch_add(1, Ordering::Relaxed);
            }
            SignRequestKind::Vote => {
                self.sign_requests_vote.fetch_add(1, Ordering::Relaxed);
            }
            SignRequestKind::Timeout => {
                self.sign_requests_timeout.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Get sign request count by kind.
    pub fn sign_requests_by_kind(&self, kind: SignRequestKind) -> u64 {
        match kind {
            SignRequestKind::Proposal => self.sign_requests_proposal.load(Ordering::Relaxed),
            SignRequestKind::Vote => self.sign_requests_vote.load(Ordering::Relaxed),
            SignRequestKind::Timeout => self.sign_requests_timeout.load(Ordering::Relaxed),
        }
    }

    /// Get total sign requests.
    pub fn sign_requests_total(&self) -> u64 {
        self.sign_requests_proposal.load(Ordering::Relaxed)
            + self.sign_requests_vote.load(Ordering::Relaxed)
            + self.sign_requests_timeout.load(Ordering::Relaxed)
    }

    /// Increment sign failure counter.
    pub fn inc_sign_failure(&self) {
        self.sign_failures_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Get total sign failures.
    pub fn sign_failures_total(&self) -> u64 {
        self.sign_failures_total.load(Ordering::Relaxed)
    }

    /// Record a keystore load success.
    pub fn inc_keystore_load_success(&self, backend: KeystoreBackendKind) {
        match backend {
            KeystoreBackendKind::PlainFs => {
                self.keystore_load_success_plainfs
                    .fetch_add(1, Ordering::Relaxed);
            }
            KeystoreBackendKind::EncryptedFsV1 => {
                self.keystore_load_success_encrypted
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Record a keystore load failure.
    pub fn inc_keystore_load_failure(&self, backend: KeystoreBackendKind) {
        match backend {
            KeystoreBackendKind::PlainFs => {
                self.keystore_load_failure_plainfs
                    .fetch_add(1, Ordering::Relaxed);
            }
            KeystoreBackendKind::EncryptedFsV1 => {
                self.keystore_load_failure_encrypted
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Get keystore load success count by backend.
    pub fn keystore_load_success_by_backend(&self, backend: KeystoreBackendKind) -> u64 {
        match backend {
            KeystoreBackendKind::PlainFs => {
                self.keystore_load_success_plainfs.load(Ordering::Relaxed)
            }
            KeystoreBackendKind::EncryptedFsV1 => {
                self.keystore_load_success_encrypted.load(Ordering::Relaxed)
            }
        }
    }

    /// Get keystore load failure count by backend.
    pub fn keystore_load_failure_by_backend(&self, backend: KeystoreBackendKind) -> u64 {
        match backend {
            KeystoreBackendKind::PlainFs => {
                self.keystore_load_failure_plainfs.load(Ordering::Relaxed)
            }
            KeystoreBackendKind::EncryptedFsV1 => {
                self.keystore_load_failure_encrypted.load(Ordering::Relaxed)
            }
        }
    }

    /// Get total keystore load successes.
    pub fn keystore_load_success_total(&self) -> u64 {
        self.keystore_load_success_plainfs.load(Ordering::Relaxed)
            + self.keystore_load_success_encrypted.load(Ordering::Relaxed)
    }

    /// Get total keystore load failures.
    pub fn keystore_load_failure_total(&self) -> u64 {
        self.keystore_load_failure_plainfs.load(Ordering::Relaxed)
            + self.keystore_load_failure_encrypted.load(Ordering::Relaxed)
    }

    /// Format signer/keystore metrics as Prometheus-style output.
    pub fn format_metrics(&self) -> String {
        let mut output = String::new();
        output.push_str("\n# Signer/Keystore metrics (T154)\n");
        output.push_str(&format!(
            "qbind_signer_sign_requests_total{{kind=\"proposal\"}} {}\n",
            self.sign_requests_by_kind(SignRequestKind::Proposal)
        ));
        output.push_str(&format!(
            "qbind_signer_sign_requests_total{{kind=\"vote\"}} {}\n",
            self.sign_requests_by_kind(SignRequestKind::Vote)
        ));
        output.push_str(&format!(
            "qbind_signer_sign_requests_total{{kind=\"timeout\"}} {}\n",
            self.sign_requests_by_kind(SignRequestKind::Timeout)
        ));
        output.push_str(&format!(
            "qbind_signer_sign_failures_total {}\n",
            self.sign_failures_total()
        ));
        output.push_str(&format!(
            "qbind_keystore_load_success_total{{backend=\"PlainFs\"}} {}\n",
            self.keystore_load_success_by_backend(KeystoreBackendKind::PlainFs)
        ));
        output.push_str(&format!(
            "qbind_keystore_load_success_total{{backend=\"EncryptedFsV1\"}} {}\n",
            self.keystore_load_success_by_backend(KeystoreBackendKind::EncryptedFsV1)
        ));
        output.push_str(&format!(
            "qbind_keystore_load_failure_total{{backend=\"PlainFs\"}} {}\n",
            self.keystore_load_failure_by_backend(KeystoreBackendKind::PlainFs)
        ));
        output.push_str(&format!(
            "qbind_keystore_load_failure_total{{backend=\"EncryptedFsV1\"}} {}\n",
            self.keystore_load_failure_by_backend(KeystoreBackendKind::EncryptedFsV1)
        ));
        output
    }
}

/// Kind of sign request (T154).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignRequestKind {
    /// Proposal signing.
    Proposal,
    /// Vote signing.
    Vote,
    /// Timeout signing.
    Timeout,
}

/// Keystore backend kind (T154).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeystoreBackendKind {
    /// PlainFs backend (unencrypted JSON).
    PlainFs,
    /// EncryptedFsV1 backend (AEAD encrypted).
    EncryptedFsV1,
}

/// Signer mode kind for metrics (T210).
///
/// Represents the configured signer mode for telemetry and observability.
/// This enum mirrors `SignerMode` in `node_config` but is designed for
/// metrics contexts where we need display strings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignerModeKind {
    /// Loopback testing mode (development only).
    LoopbackTesting,
    /// Encrypted filesystem keystore.
    EncryptedFsV1,
    /// Remote signer service.
    RemoteSigner,
    /// Hardware Security Module via PKCS#11.
    HsmPkcs11,
}

impl SignerModeKind {
    /// Get the display string for this signer mode.
    pub fn as_str(&self) -> &'static str {
        match self {
            SignerModeKind::LoopbackTesting => "loopback-testing",
            SignerModeKind::EncryptedFsV1 => "encrypted-fs",
            SignerModeKind::RemoteSigner => "remote-signer",
            SignerModeKind::HsmPkcs11 => "hsm-pkcs11",
        }
    }

    /// Check if this is a production-safe signer mode.
    ///
    /// Returns `true` for modes allowed on MainNet, `false` for development-only modes.
    pub fn is_production_safe(&self) -> bool {
        match self {
            SignerModeKind::LoopbackTesting => false,
            SignerModeKind::EncryptedFsV1 => true,
            SignerModeKind::RemoteSigner => true,
            SignerModeKind::HsmPkcs11 => true,
        }
    }
}

impl std::fmt::Display for SignerModeKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

// ============================================================================
// SignerIsolationMetrics (M10) - Production-grade key isolation metrics
// ============================================================================

// Note: Uses the existing SignerHealth enum defined later in this file.
// SignerHealth variants: Healthy, Degraded, Failed
// For M10 "unavailable", we use Failed status.

/// Metrics for production-grade signer isolation (M10).
///
/// Tracks:
/// - signer_requests_total by mode (local/remote/hsm) and kind (proposal/vote/timeout)
/// - signer_failures_total by mode and reason
/// - signer_latency_ms histogram buckets
/// - signer_health_status
/// - signer_replay_rejections_total
/// - signer_connect/disconnect events
///
/// # Security Note
///
/// No secrets, key IDs, passphrases, or key material are exposed
/// in these metrics. Only aggregate counts and latencies are tracked.
///
/// # Thread Safety
///
/// All counters use `AtomicU64` with relaxed ordering for performance.
#[derive(Debug, Default)]
pub struct SignerIsolationMetrics {
    // Request counters by mode and kind
    requests_local_proposal: AtomicU64,
    requests_local_vote: AtomicU64,
    requests_local_timeout: AtomicU64,
    requests_remote_proposal: AtomicU64,
    requests_remote_vote: AtomicU64,
    requests_remote_timeout: AtomicU64,
    requests_hsm_proposal: AtomicU64,
    requests_hsm_vote: AtomicU64,
    requests_hsm_timeout: AtomicU64,

    // Failure counters by mode and reason
    failures_local_crypto: AtomicU64,
    failures_local_invalid_key: AtomicU64,
    failures_remote_unavailable: AtomicU64,
    failures_remote_timeout: AtomicU64,
    failures_remote_replay: AtomicU64,
    failures_remote_malformed: AtomicU64,
    failures_hsm_unavailable: AtomicU64,
    failures_hsm_session: AtomicU64,

    // Latency histogram buckets (ms): 1, 5, 10, 25, 50, 100, 250, 500, 1000, +Inf
    latency_bucket_1ms: AtomicU64,
    latency_bucket_5ms: AtomicU64,
    latency_bucket_10ms: AtomicU64,
    latency_bucket_25ms: AtomicU64,
    latency_bucket_50ms: AtomicU64,
    latency_bucket_100ms: AtomicU64,
    latency_bucket_250ms: AtomicU64,
    latency_bucket_500ms: AtomicU64,
    latency_bucket_1000ms: AtomicU64,
    latency_bucket_inf: AtomicU64,
    latency_sum_ms: AtomicU64,
    latency_count: AtomicU64,

    // Health and connection tracking
    health_status: AtomicU64, // 0=unavailable, 1=degraded, 2=healthy
    connect_total: AtomicU64,
    disconnect_total: AtomicU64,
    replay_rejections_total: AtomicU64,
}

impl SignerIsolationMetrics {
    /// Create a new metrics instance with all counters at zero.
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a signer request.
    pub fn inc_request(&self, mode: SignerModeKind, kind: SignRequestKind) {
        match (mode, kind) {
            (
                SignerModeKind::LoopbackTesting | SignerModeKind::EncryptedFsV1,
                SignRequestKind::Proposal,
            ) => {
                self.requests_local_proposal.fetch_add(1, Ordering::Relaxed);
            }
            (
                SignerModeKind::LoopbackTesting | SignerModeKind::EncryptedFsV1,
                SignRequestKind::Vote,
            ) => {
                self.requests_local_vote.fetch_add(1, Ordering::Relaxed);
            }
            (
                SignerModeKind::LoopbackTesting | SignerModeKind::EncryptedFsV1,
                SignRequestKind::Timeout,
            ) => {
                self.requests_local_timeout.fetch_add(1, Ordering::Relaxed);
            }
            (SignerModeKind::RemoteSigner, SignRequestKind::Proposal) => {
                self.requests_remote_proposal
                    .fetch_add(1, Ordering::Relaxed);
            }
            (SignerModeKind::RemoteSigner, SignRequestKind::Vote) => {
                self.requests_remote_vote.fetch_add(1, Ordering::Relaxed);
            }
            (SignerModeKind::RemoteSigner, SignRequestKind::Timeout) => {
                self.requests_remote_timeout.fetch_add(1, Ordering::Relaxed);
            }
            (SignerModeKind::HsmPkcs11, SignRequestKind::Proposal) => {
                self.requests_hsm_proposal.fetch_add(1, Ordering::Relaxed);
            }
            (SignerModeKind::HsmPkcs11, SignRequestKind::Vote) => {
                self.requests_hsm_vote.fetch_add(1, Ordering::Relaxed);
            }
            (SignerModeKind::HsmPkcs11, SignRequestKind::Timeout) => {
                self.requests_hsm_timeout.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Get total requests for a mode.
    pub fn requests_total_by_mode(&self, mode: SignerModeKind) -> u64 {
        match mode {
            SignerModeKind::LoopbackTesting | SignerModeKind::EncryptedFsV1 => {
                self.requests_local_proposal.load(Ordering::Relaxed)
                    + self.requests_local_vote.load(Ordering::Relaxed)
                    + self.requests_local_timeout.load(Ordering::Relaxed)
            }
            SignerModeKind::RemoteSigner => {
                self.requests_remote_proposal.load(Ordering::Relaxed)
                    + self.requests_remote_vote.load(Ordering::Relaxed)
                    + self.requests_remote_timeout.load(Ordering::Relaxed)
            }
            SignerModeKind::HsmPkcs11 => {
                self.requests_hsm_proposal.load(Ordering::Relaxed)
                    + self.requests_hsm_vote.load(Ordering::Relaxed)
                    + self.requests_hsm_timeout.load(Ordering::Relaxed)
            }
        }
    }

    /// Get total requests across all modes.
    pub fn requests_total(&self) -> u64 {
        self.requests_local_proposal.load(Ordering::Relaxed)
            + self.requests_local_vote.load(Ordering::Relaxed)
            + self.requests_local_timeout.load(Ordering::Relaxed)
            + self.requests_remote_proposal.load(Ordering::Relaxed)
            + self.requests_remote_vote.load(Ordering::Relaxed)
            + self.requests_remote_timeout.load(Ordering::Relaxed)
            + self.requests_hsm_proposal.load(Ordering::Relaxed)
            + self.requests_hsm_vote.load(Ordering::Relaxed)
            + self.requests_hsm_timeout.load(Ordering::Relaxed)
    }

    /// Record a local signer failure.
    pub fn inc_failure_local_crypto(&self) {
        self.failures_local_crypto.fetch_add(1, Ordering::Relaxed);
    }

    /// Record a local invalid key failure.
    pub fn inc_failure_local_invalid_key(&self) {
        self.failures_local_invalid_key
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Record a remote signer unavailable failure.
    pub fn inc_failure_remote_unavailable(&self) {
        self.failures_remote_unavailable
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Record a remote signer timeout failure.
    pub fn inc_failure_remote_timeout(&self) {
        self.failures_remote_timeout.fetch_add(1, Ordering::Relaxed);
    }

    /// Record a remote signer replay rejection.
    pub fn inc_failure_remote_replay(&self) {
        self.failures_remote_replay.fetch_add(1, Ordering::Relaxed);
        self.replay_rejections_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Record a remote signer malformed response.
    pub fn inc_failure_remote_malformed(&self) {
        self.failures_remote_malformed
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Record an HSM unavailable failure.
    pub fn inc_failure_hsm_unavailable(&self) {
        self.failures_hsm_unavailable
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Record an HSM session error.
    pub fn inc_failure_hsm_session(&self) {
        self.failures_hsm_session.fetch_add(1, Ordering::Relaxed);
    }

    /// Get total failures across all modes.
    pub fn failures_total(&self) -> u64 {
        self.failures_local_crypto.load(Ordering::Relaxed)
            + self.failures_local_invalid_key.load(Ordering::Relaxed)
            + self.failures_remote_unavailable.load(Ordering::Relaxed)
            + self.failures_remote_timeout.load(Ordering::Relaxed)
            + self.failures_remote_replay.load(Ordering::Relaxed)
            + self.failures_remote_malformed.load(Ordering::Relaxed)
            + self.failures_hsm_unavailable.load(Ordering::Relaxed)
            + self.failures_hsm_session.load(Ordering::Relaxed)
    }

    /// Record a signing latency observation.
    pub fn record_latency(&self, latency_ms: u64) {
        self.latency_sum_ms.fetch_add(latency_ms, Ordering::Relaxed);
        self.latency_count.fetch_add(1, Ordering::Relaxed);

        // Update histogram buckets (cumulative)
        if latency_ms <= 1 {
            self.latency_bucket_1ms.fetch_add(1, Ordering::Relaxed);
        }
        if latency_ms <= 5 {
            self.latency_bucket_5ms.fetch_add(1, Ordering::Relaxed);
        }
        if latency_ms <= 10 {
            self.latency_bucket_10ms.fetch_add(1, Ordering::Relaxed);
        }
        if latency_ms <= 25 {
            self.latency_bucket_25ms.fetch_add(1, Ordering::Relaxed);
        }
        if latency_ms <= 50 {
            self.latency_bucket_50ms.fetch_add(1, Ordering::Relaxed);
        }
        if latency_ms <= 100 {
            self.latency_bucket_100ms.fetch_add(1, Ordering::Relaxed);
        }
        if latency_ms <= 250 {
            self.latency_bucket_250ms.fetch_add(1, Ordering::Relaxed);
        }
        if latency_ms <= 500 {
            self.latency_bucket_500ms.fetch_add(1, Ordering::Relaxed);
        }
        if latency_ms <= 1000 {
            self.latency_bucket_1000ms.fetch_add(1, Ordering::Relaxed);
        }
        self.latency_bucket_inf.fetch_add(1, Ordering::Relaxed);
    }

    /// Get average latency in milliseconds.
    pub fn avg_latency_ms(&self) -> f64 {
        let count = self.latency_count.load(Ordering::Relaxed);
        if count == 0 {
            0.0
        } else {
            self.latency_sum_ms.load(Ordering::Relaxed) as f64 / count as f64
        }
    }

    /// Set the health status.
    pub fn set_health(&self, health: SignerHealth) {
        let value = match health {
            SignerHealth::Failed => 0, // Failed = unavailable/fail-closed
            SignerHealth::Degraded => 1,
            SignerHealth::Healthy => 2,
        };
        self.health_status.store(value, Ordering::Relaxed);
    }

    /// Get the health status.
    pub fn health(&self) -> SignerHealth {
        match self.health_status.load(Ordering::Relaxed) {
            0 => SignerHealth::Failed,
            1 => SignerHealth::Degraded,
            _ => SignerHealth::Healthy,
        }
    }

    /// Record a signer connect event.
    pub fn inc_connect(&self) {
        self.connect_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Record a signer disconnect event.
    pub fn inc_disconnect(&self) {
        self.disconnect_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Get total connect events.
    pub fn connect_total(&self) -> u64 {
        self.connect_total.load(Ordering::Relaxed)
    }

    /// Get total disconnect events.
    pub fn disconnect_total(&self) -> u64 {
        self.disconnect_total.load(Ordering::Relaxed)
    }

    /// Get total replay rejections.
    pub fn replay_rejections_total(&self) -> u64 {
        self.replay_rejections_total.load(Ordering::Relaxed)
    }

    /// Format metrics as Prometheus-style output.
    pub fn format_metrics(&self) -> String {
        let mut output = String::new();
        output.push_str("\n# Signer isolation metrics (M10)\n");

        // Requests by mode and kind
        output.push_str(&format!(
            "qbind_signer_requests_total{{mode=\"local\",kind=\"proposal\"}} {}\n",
            self.requests_local_proposal.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_signer_requests_total{{mode=\"local\",kind=\"vote\"}} {}\n",
            self.requests_local_vote.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_signer_requests_total{{mode=\"local\",kind=\"timeout\"}} {}\n",
            self.requests_local_timeout.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_signer_requests_total{{mode=\"remote\",kind=\"proposal\"}} {}\n",
            self.requests_remote_proposal.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_signer_requests_total{{mode=\"remote\",kind=\"vote\"}} {}\n",
            self.requests_remote_vote.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_signer_requests_total{{mode=\"remote\",kind=\"timeout\"}} {}\n",
            self.requests_remote_timeout.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_signer_requests_total{{mode=\"hsm\",kind=\"proposal\"}} {}\n",
            self.requests_hsm_proposal.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_signer_requests_total{{mode=\"hsm\",kind=\"vote\"}} {}\n",
            self.requests_hsm_vote.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_signer_requests_total{{mode=\"hsm\",kind=\"timeout\"}} {}\n",
            self.requests_hsm_timeout.load(Ordering::Relaxed)
        ));

        // Failures by mode and reason
        output.push_str(&format!(
            "qbind_signer_failures_total{{mode=\"local\",reason=\"crypto\"}} {}\n",
            self.failures_local_crypto.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_signer_failures_total{{mode=\"local\",reason=\"invalid_key\"}} {}\n",
            self.failures_local_invalid_key.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_signer_failures_total{{mode=\"remote\",reason=\"unavailable\"}} {}\n",
            self.failures_remote_unavailable.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_signer_failures_total{{mode=\"remote\",reason=\"timeout\"}} {}\n",
            self.failures_remote_timeout.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_signer_failures_total{{mode=\"remote\",reason=\"replay\"}} {}\n",
            self.failures_remote_replay.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_signer_failures_total{{mode=\"remote\",reason=\"malformed\"}} {}\n",
            self.failures_remote_malformed.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_signer_failures_total{{mode=\"hsm\",reason=\"unavailable\"}} {}\n",
            self.failures_hsm_unavailable.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_signer_failures_total{{mode=\"hsm\",reason=\"session\"}} {}\n",
            self.failures_hsm_session.load(Ordering::Relaxed)
        ));

        // Latency histogram
        output.push_str(&format!(
            "qbind_signer_latency_ms_bucket{{le=\"1\"}} {}\n",
            self.latency_bucket_1ms.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_signer_latency_ms_bucket{{le=\"5\"}} {}\n",
            self.latency_bucket_5ms.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_signer_latency_ms_bucket{{le=\"10\"}} {}\n",
            self.latency_bucket_10ms.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_signer_latency_ms_bucket{{le=\"25\"}} {}\n",
            self.latency_bucket_25ms.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_signer_latency_ms_bucket{{le=\"50\"}} {}\n",
            self.latency_bucket_50ms.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_signer_latency_ms_bucket{{le=\"100\"}} {}\n",
            self.latency_bucket_100ms.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_signer_latency_ms_bucket{{le=\"250\"}} {}\n",
            self.latency_bucket_250ms.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_signer_latency_ms_bucket{{le=\"500\"}} {}\n",
            self.latency_bucket_500ms.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_signer_latency_ms_bucket{{le=\"1000\"}} {}\n",
            self.latency_bucket_1000ms.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_signer_latency_ms_bucket{{le=\"+Inf\"}} {}\n",
            self.latency_bucket_inf.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_signer_latency_ms_sum {}\n",
            self.latency_sum_ms.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_signer_latency_ms_count {}\n",
            self.latency_count.load(Ordering::Relaxed)
        ));

        // Health and connection events
        output.push_str(&format!(
            "qbind_signer_health_status{{status=\"{}\"}} 1\n",
            self.health()
        ));
        output.push_str(&format!(
            "qbind_signer_connect_total {}\n",
            self.connect_total()
        ));
        output.push_str(&format!(
            "qbind_signer_disconnect_total {}\n",
            self.disconnect_total()
        ));
        output.push_str(&format!(
            "qbind_signer_replay_rejections_total {}\n",
            self.replay_rejections_total()
        ));

        output
    }
}

// ============================================================================
// EnvironmentMetrics (T162) - Network environment info metric
// ============================================================================

/// Static metric indicating the network environment.
///
/// This metric exposes the selected network environment (DevNet/TestNet/MainNet)
/// as a gauge with a label, allowing operators to identify which network a node
/// is running on.
///
/// # Prometheus Format
///
/// ```text
/// qbind_build_env{network="devnet"} 1
/// ```
///
/// # Usage (T162)
///
/// ```ignore
/// use qbind_node::metrics::EnvironmentMetrics;
/// use qbind_types::NetworkEnvironment;
///
/// let metrics = EnvironmentMetrics::new(NetworkEnvironment::Testnet);
/// assert_eq!(metrics.network(), "testnet");
/// assert_eq!(metrics.chain_id_hex(), "0x51424e4454535400");
/// ```
#[derive(Debug, Clone)]
pub struct EnvironmentMetrics {
    /// The network environment string (lowercase).
    network: &'static str,
    /// The chain ID as a hex string (for logging/metrics).
    chain_id_hex: String,
    /// The domain scope (DEV/TST/MAIN).
    scope: &'static str,
}

impl EnvironmentMetrics {
    /// Create new environment metrics from a NetworkEnvironment.
    pub fn new(env: qbind_types::NetworkEnvironment) -> Self {
        let network = match env {
            qbind_types::NetworkEnvironment::Devnet => "devnet",
            qbind_types::NetworkEnvironment::Testnet => "testnet",
            qbind_types::NetworkEnvironment::Mainnet => "mainnet",
        };
        let chain_id_hex = format!("0x{:016x}", env.chain_id().as_u64());
        let scope = env.scope();
        Self {
            network,
            chain_id_hex,
            scope,
        }
    }

    /// Create default environment metrics (DevNet).
    pub fn default_devnet() -> Self {
        Self::new(qbind_types::NetworkEnvironment::Devnet)
    }

    /// Get the network string (lowercase).
    pub fn network(&self) -> &'static str {
        self.network
    }

    /// Get the chain ID as a hex string.
    pub fn chain_id_hex(&self) -> &str {
        &self.chain_id_hex
    }

    /// Get the domain scope (DEV/TST/MAIN).
    pub fn scope(&self) -> &'static str {
        self.scope
    }

    /// Format environment metrics as Prometheus-style output.
    pub fn format_metrics(&self) -> String {
        let mut output = String::new();
        output.push_str("\n# Environment metrics (T162)\n");
        // Static gauge indicating the environment
        output.push_str(&format!(
            "qbind_build_env{{network=\"{}\"}} 1\n",
            self.network
        ));
        // Chain ID as info metric
        output.push_str(&format!(
            "qbind_chain_id{{network=\"{}\",chain_id=\"{}\",scope=\"{}\"}} 1\n",
            self.network, self.chain_id_hex, self.scope
        ));
        output
    }
}

// ============================================================================
// VerifyPoolMetrics (T154) - Already exists in verify_pool.rs, but we add
// additional centralized access via NodeMetrics
// ============================================================================

// Note: VerifyPoolMetrics is already defined in verify_pool.rs and tracks:
// - qbind_verify_jobs_submitted_total
// - qbind_verify_jobs_dropped_total
// - qbind_verify_jobs_ok_total
// - qbind_verify_jobs_failed_total
// We'll integrate these into the NodeMetrics format_metrics output.

// ============================================================================
// NodeMetrics - Combined metrics container
// ============================================================================

use crate::channel_config::ChannelCapacityConfig;

/// Run 381: runtime build/chain context for the `qbind_node_build_info`
/// low-cardinality info metric.
///
/// Only carries a fixed-vocabulary environment string (`devnet` / `testnet` /
/// `mainnet`) and a canonical chain-id hex string. It NEVER carries paths,
/// hostnames, private endpoints, or high-cardinality values.
#[derive(Debug, Clone)]
pub struct BuildInfoContext {
    /// Network environment name (fixed vocabulary, low cardinality).
    pub env: String,
    /// Canonical chain-id hex (e.g. `0x0000000000000000`).
    pub chain_id: String,
}

/// Sanitize a Prometheus label value to keep it low-cardinality and secret-free.
///
/// Restricts to `[A-Za-z0-9._-]`, replacing any other byte with `_`, and caps
/// the length. Empty or all-invalid input renders as `unknown`. This guarantees
/// no quotes/newlines/backslashes can break the exposition format and that no
/// stray path/hostname characters leak through a build label.
fn sanitize_info_label(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "unknown".to_string();
    }
    let mut out = String::with_capacity(trimmed.len().min(64));
    for ch in trimmed.chars().take(64) {
        if ch.is_ascii_alphanumeric() || ch == '.' || ch == '_' || ch == '-' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "unknown".to_string()
    } else {
        out
    }
}

/// Run 381: best-effort free bytes available on the filesystem backing `path`.
///
/// Uses `statvfs(3)` on unix; returns `None` on any error or on non-unix
/// targets so the caller can honestly omit the gauge rather than panic or fake
/// a value. Only the numeric result is ever exported — never the path.
#[cfg(unix)]
fn data_dir_free_bytes(path: &std::path::Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    // SAFETY: `statvfs` fills a caller-provided struct; `c_path` is a valid
    // NUL-terminated C string that outlives the call. We check the return code
    // before reading any field.
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        return None;
    }
    // Prefer the fundamental block size (`f_frsize`); fall back to `f_bsize`.
    let block = if stat.f_frsize != 0 {
        stat.f_frsize as u64
    } else {
        stat.f_bsize as u64
    };
    let avail = stat.f_bavail as u64;
    Some(avail.saturating_mul(block))
}

/// Non-unix fallback: no portable free-space syscall, so the gauge is omitted.
#[cfg(not(unix))]
fn data_dir_free_bytes(_path: &std::path::Path) -> Option<u64> {
    None
}



/// Combined metrics for the async consensus node.
///
/// This struct aggregates all metrics categories and provides a single
/// point of access for observability.
///
/// # Usage
///
/// ```ignore
/// use qbind_node::metrics::NodeMetrics;
/// use qbind_node::channel_config::ChannelCapacityConfig;
/// use std::sync::Arc;
///
/// let metrics = Arc::new(NodeMetrics::new());
///
/// // Network events
/// metrics.network().inc_inbound_vote();
/// metrics.network().inc_outbound_vote_broadcast();
///
/// // Runtime events
/// metrics.runtime().inc_events_tick();
///
/// // Blocking operations
/// metrics.spawn_blocking().record_blocking_duration(duration);
///
/// // Per-peer metrics (T90.4)
/// metrics.peer_network().inc_inbound(PeerId(1), InboundMsgKind::Vote);
///
/// // Consensus round metrics (T90.5)
/// metrics.consensus_round().record_view_duration(Duration::from_millis(50));
///
/// // Connection limit metrics (T105)
/// metrics.connection_limit().inc_inbound_rejected();
///
/// // Storage metrics (T107)
/// metrics.storage().record(StorageOp::PutBlock, Duration::from_micros(500));
///
/// // Commit metrics (T107)
/// metrics.commit().record_commit(Duration::from_millis(5));
///
/// // Consensus progress metrics (T127)
/// metrics.progress().inc_qcs_formed();
/// metrics.progress().inc_votes_observed();
///
/// // Set channel capacity config for metrics export
/// metrics.set_channel_config(ChannelCapacityConfig::default());
///
/// // Environment metrics (T162)
/// metrics.set_environment(qbind_types::NetworkEnvironment::Testnet);
/// ```
// ============================================================================
// P2pMetrics - P2P transport metrics (T172)
// ============================================================================
/// Metrics for P2P transport layer (T172, T205).
///
/// Tracks connection counts, bytes sent/received, and message flow for the
/// P2P transport service. Extended in T205 to include discovery and liveness metrics.
///
/// # Prometheus-style naming
///
/// - `qbind_p2p_connections_current` → `connections_current()`
/// - `qbind_p2p_bytes_sent_total` → `bytes_sent_total()`
/// - `qbind_p2p_bytes_received_total` → `bytes_received_total()`
/// - `qbind_p2p_messages_sent_total{kind="..."}` → `messages_sent_total(kind)`
/// - `qbind_p2p_messages_received_total{kind="..."}` → `messages_received_total(kind)`
///
/// ## T205 Discovery/Liveness Metrics
///
/// - `qbind_p2p_outbound_peers` → `outbound_peers()`
/// - `qbind_p2p_inbound_peers` → `inbound_peers()`
/// - `qbind_p2p_known_peers` → `known_peers()`
/// - `qbind_p2p_discovery_enabled` → `discovery_enabled()` (0/1)
/// - `qbind_p2p_peer_discovered_total` → `peer_discovered_total()`
/// - `qbind_p2p_peer_evicted_total{reason="liveness"}` → `peer_evicted_liveness_total()`
/// - `qbind_p2p_heartbeat_sent_total` → `heartbeat_sent_total()`
/// - `qbind_p2p_heartbeat_failed_total` → `heartbeat_failed_total()`
#[derive(Debug, Default)]
pub struct P2pMetrics {
    connections_current: AtomicU64,
    /// R288: the single authoritative monotonic count of active-peer-registry
    /// insertions. This same `Arc<AtomicU64>` is shared with the transport
    /// registry via `TcpKemTlsP2pService::set_active_peer_publications_counter`,
    /// so the insertion site and this exporter increment/read ONE counter — no
    /// mirror, no setter. Rendered as `qbind_p2p_active_peer_publications_total`.
    active_peer_publications_total: Arc<AtomicU64>,
    bytes_sent_total: AtomicU64,
    bytes_received_total: AtomicU64,
    messages_sent_consensus: AtomicU64,
    messages_sent_dag: AtomicU64,
    messages_sent_control: AtomicU64,
    messages_received_consensus: AtomicU64,
    messages_received_dag: AtomicU64,
    messages_received_control: AtomicU64,

    // T205: Discovery and liveness metrics
    /// Current number of outbound peer connections.
    outbound_peers: AtomicU64,
    /// Current number of inbound peer connections.
    inbound_peers: AtomicU64,
    /// Current number of known peers in the peer table.
    known_peers: AtomicU64,
    /// Whether discovery is enabled (0 or 1).
    discovery_enabled: AtomicU64,
    /// Total number of peers discovered via peer exchange.
    peer_discovered_total: AtomicU64,
    /// Total number of peers evicted due to liveness failure.
    peer_evicted_liveness_total: AtomicU64,
    /// Total number of heartbeat Pings sent.
    heartbeat_sent_total: AtomicU64,
    /// Total number of heartbeats that failed (no Pong received).
    heartbeat_failed_total: AtomicU64,

    // T206: Diversity (anti-eclipse) metrics
    /// Current diversity mode (0=Off, 1=Warn, 2=Enforce).
    diversity_mode: AtomicU64,
    /// Current number of distinct outbound buckets.
    diversity_distinct_buckets: AtomicU64,
    /// Current max bucket fraction of outbound peers (basis points).
    diversity_max_bucket_fraction_bps: AtomicU64,
    /// Total peers rejected due to /24 prefix limit.
    peer_rejected_prefix24_total: AtomicU64,
    /// Total peers rejected due to /16 prefix limit.
    peer_rejected_prefix16_total: AtomicU64,
    /// Total peers rejected due to max fraction limit.
    peer_rejected_max_fraction_total: AtomicU64,
    /// Total diversity violations in warn mode.
    diversity_violation_warn_total: AtomicU64,
    /// Total diversity violations in enforce mode.
    diversity_violation_enforce_total: AtomicU64,

    // ========================================================================
    // T226: Enhanced Discovery and Liveness Metrics
    // ========================================================================
    /// Total number of discovery exchanges attempted.
    discovery_exchange_total: AtomicU64,
    /// Total number of successful discovery exchanges.
    discovery_exchange_success: AtomicU64,
    /// Total number of failed discovery exchanges.
    discovery_exchange_failure: AtomicU64,
    /// Total number of outbound connection attempts from discovery.
    discovery_dial_attempt_total: AtomicU64,
    /// Total number of successful outbound connections from discovery.
    discovery_dial_success: AtomicU64,
    /// Total number of failed outbound connection attempts from discovery.
    discovery_dial_failure: AtomicU64,
    /// Total heartbeat Pongs received (successful responses).
    heartbeat_success_total: AtomicU64,
    /// Total heartbeat timeouts (no Pong within timeout period).
    heartbeat_timeout_total: AtomicU64,
    /// Count of peers with liveness score in [90, 100] (excellent).
    liveness_score_bucket_excellent: AtomicU64,
    /// Count of peers with liveness score in [70, 89] (good).
    liveness_score_bucket_good: AtomicU64,
    /// Count of peers with liveness score in [50, 69] (fair).
    liveness_score_bucket_fair: AtomicU64,
    /// Count of peers with liveness score in [30, 49] (poor).
    liveness_score_bucket_poor: AtomicU64,
    /// Count of peers with liveness score in [0, 29] (critical - near eviction).
    liveness_score_bucket_critical: AtomicU64,
    /// Configuration: Discovery interval in seconds.
    discovery_interval_secs: AtomicU64,
    /// Configuration: Heartbeat interval in seconds.
    heartbeat_interval_secs: AtomicU64,
    /// Configuration: Heartbeat timeout in seconds.
    heartbeat_timeout_secs: AtomicU64,
    /// Configuration: Maximum heartbeat failures before eviction.
    max_heartbeat_failures: AtomicU64,
    /// Configuration: Target outbound peers.
    target_outbound_peers: AtomicU64,
    /// Configuration: Maximum known peers.
    max_known_peers: AtomicU64,

    // ------------------------------------------------------------------
    // Run 037 (C4 piece (c)) — production-honest PQC KEMTLS root-key
    // distribution observability.
    //
    // Exposed names (Prometheus-style):
    //   qbind_p2p_pqc_root_mode               (gauge: 0=test-grade, 1=pqc-static-root)
    //   qbind_p2p_pqc_roots_configured        (gauge)
    //   qbind_p2p_pqc_cert_verify_accepted_total
    //   qbind_p2p_pqc_cert_verify_rejected_total
    //   qbind_p2p_pqc_cert_rejected_unknown_root_total
    //   qbind_p2p_pqc_cert_rejected_wrong_suite_total
    //   qbind_p2p_pqc_cert_rejected_bad_signature_total
    //   qbind_p2p_pqc_cert_rejected_validator_mismatch_total
    //   qbind_p2p_pqc_cert_rejected_malformed_total
    //   qbind_p2p_pqc_cert_rejected_expired_total
    // ------------------------------------------------------------------
    /// Active mutual-auth root mode: 0 = test-grade DummySig (default
    /// pre-Run-037), 1 = pqc-static-root (Run 037).
    pqc_root_mode: AtomicU64,
    /// Number of `--p2p-trusted-root` entries configured at startup.
    pqc_roots_configured: AtomicU64,
    /// Total successful PQC delegation cert verifications.
    pqc_cert_verify_accepted_total: AtomicU64,
    /// Total rejected PQC delegation cert verifications (any reason).
    pqc_cert_verify_rejected_total: AtomicU64,
    /// Sub-counter: rejected because `root_key_id` is not in the
    /// configured trust set.
    pqc_cert_rejected_unknown_root_total: AtomicU64,
    /// Sub-counter: rejected because `sig_suite_id` is not registered
    /// in the crypto provider.
    pqc_cert_rejected_wrong_suite_total: AtomicU64,
    /// Sub-counter: rejected because the ML-DSA-44 signature did not
    /// verify under the configured root pk.
    pqc_cert_rejected_bad_signature_total: AtomicU64,
    /// Sub-counter: rejected because the `validator_id` field did not
    /// match the expected dialer identity.
    pqc_cert_rejected_validator_mismatch_total: AtomicU64,
    /// Sub-counter: rejected because the cert bytes did not parse.
    pqc_cert_rejected_malformed_total: AtomicU64,
    /// Sub-counter: rejected because the cert is outside its validity
    /// window.
    pqc_cert_rejected_expired_total: AtomicU64,
    /// Run 052 sub-counter: rejected because the cert's canonical
    /// leaf fingerprint matches an active entry on the trust bundle's
    /// leaf-cert revocation list. Counts only events where every other
    /// PQC cert verification check (parse, root lookup, signature,
    /// validity window, dialer-side validator-id) had already
    /// succeeded — i.e. the cert was a valid, in-window, correctly
    /// signed delegation that nonetheless MUST be refused because
    /// it was revoked. This is bumped via the `CertVerifyMetricsSink`
    /// adapter on the same per-event "exactly once" contract as the
    /// other Run 037/044/045 sub-counters and also bumps the
    /// aggregate `pqc_cert_verify_rejected_total`.
    pqc_cert_rejected_revoked_total: AtomicU64,

    // ------------------------------------------------------------------
    // Run 050 (C4 piece: PQC transport trust-anchor lifecycle — foundation
    // layer). All values are set at startup and remain steady for the
    // lifetime of the process (the binary fails closed on any bundle
    // validation error so a successful scrape implies a healthy bundle).
    //
    // Exposed names:
    //   qbind_p2p_pqc_trust_bundle_loaded            (gauge: 0=no bundle, 1=valid bundle loaded)
    //   qbind_p2p_pqc_trust_bundle_environment       (gauge: 0=devnet, 1=testnet, 2=mainnet — meaningful only when `_loaded == 1`)
    //   qbind_p2p_pqc_trust_bundle_active_roots      (gauge)
    //   qbind_p2p_pqc_trust_bundle_revoked_roots     (gauge)
    //   qbind_p2p_pqc_trust_bundle_sequence          (gauge)
    // ------------------------------------------------------------------
    /// Gauge: 1 when a valid PQC trust bundle has been loaded into the
    /// transport's trust set at startup, 0 otherwise. Because the
    /// binary fails closed on bundle errors, a running process will
    /// only ever emit 0 (no bundle path supplied) or 1 (bundle loaded
    /// successfully).
    pqc_trust_bundle_loaded: AtomicU64,
    /// Gauge encoding the environment declared by the loaded bundle.
    /// 0=devnet, 1=testnet, 2=mainnet. Only meaningful when
    /// `qbind_p2p_pqc_trust_bundle_loaded == 1`; otherwise reads as 0
    /// by default (use the `loaded` gauge as the disambiguator).
    pqc_trust_bundle_environment: AtomicU64,
    /// Gauge: number of active, non-revoked, in-window roots
    /// contributed by the bundle.
    pqc_trust_bundle_active_roots: AtomicU64,
    /// Gauge: number of roots excluded from the active set due to
    /// being on the revocation list (does NOT include status=Retired
    /// or status=Revoked entries, which are reported only via
    /// active_roots = 0).
    pqc_trust_bundle_revoked_roots: AtomicU64,
    /// Run 062: gauge — total revocation entries declared in the
    /// underlying bundle envelope (active + pending + effective_from-
    /// future). Sticky at startup; only ever 0 (no bundle) or the
    /// loaded bundle's `revocations.len()` thereafter.
    pqc_trust_bundle_revocations_configured_total: AtomicU64,
    /// Run 062: gauge — active revocations currently enforced
    /// (root-scope + leaf-scope summed). Active iff
    /// `effective_from <= validation_time` AND
    /// (`activation_height` is `None` OR
    /// `current_height >= activation_height`).
    pqc_trust_bundle_revocations_active_total: AtomicU64,
    /// Run 062: gauge — pending revocations awaiting their declared
    /// `activation_height` to be reached (root-scope + leaf-scope
    /// summed). PENDING entries do NOT appear in any enforcement
    /// path (active_roots filter, local leaf self-check, P2P
    /// handshake revocation context); they are surfaced on this
    /// metric (and on logs) for operator observability so that a
    /// scheduled rotation window is visible before activation.
    pqc_trust_bundle_revocations_pending_total: AtomicU64,
    /// Run 062: gauge — active root-scope revocations only. Equals
    /// the existing `pqc_trust_bundle_revoked_roots` gauge by
    /// construction (kept as a separate name so the active vs.
    /// pending split is symmetrical with the leaf surface and so
    /// `revoked_roots`'s long-standing semantics are not silently
    /// re-meaning'd to include pending entries).
    pqc_trust_bundle_revocations_root_active: AtomicU64,
    /// Run 062: gauge — pending root-scope revocations only.
    pqc_trust_bundle_revocations_root_pending: AtomicU64,
    /// Run 062: gauge — active leaf-scope revocations only.
    pqc_trust_bundle_revocations_leaf_active: AtomicU64,
    /// Run 062: gauge — pending leaf-scope revocations only.
    pqc_trust_bundle_revocations_leaf_pending: AtomicU64,
    /// Gauge: bundle monotonic sequence number. Useful for operators
    /// confirming a rotation took effect on a given node.
    pqc_trust_bundle_sequence: AtomicU64,

    // ------------------------------------------------------------------
    // Run 051 (C4 piece: PQC trust-bundle ML-DSA-44 signed-bundle
    // verification). Counters/gauges added on top of the Run 050 set;
    // no Run 050 metric was renamed or removed.
    //
    // Exposed names:
    //   qbind_p2p_pqc_trust_bundle_signature_verified_total
    //       (counter; +1 exactly once per successful signed-bundle
    //       startup load; remains 0 on DevNet unsigned bundles)
    //   qbind_p2p_pqc_trust_bundle_signature_rejected_total
    //       (counter; +1 exactly once on any signed-bundle envelope
    //       rejection observable from the metrics surface — note
    //       that startup fail-closed exits before /metrics is
    //       reachable for the rejected-at-startup case; unit tests
    //       drive the counter directly.)
    //   qbind_p2p_pqc_trust_bundle_signing_keys_configured
    //       (gauge; number of --p2p-trust-bundle-signing-key entries
    //       successfully parsed)
    // ------------------------------------------------------------------
    /// Counter incremented exactly once per process whenever an
    /// ML-DSA-44 signed trust bundle successfully verified at
    /// startup. Stays at 0 for unsigned (DevNet) bundles and for
    /// processes started without `--p2p-trust-bundle`.
    pqc_trust_bundle_signature_verified_total: AtomicU64,
    /// Counter incremented on any rejected signed-bundle envelope
    /// (missing signing key, bad signature, malformed bytes,
    /// unsupported suite, suite mismatch). In the binary's
    /// fail-closed startup path the process exits before
    /// `/metrics` is scraped, so this counter is primarily observed
    /// through unit/integration tests; it is still exposed so that
    /// a future hot-reload of the trust bundle (out of scope for
    /// Run 051) can report rejected reloads.
    pqc_trust_bundle_signature_rejected_total: AtomicU64,
    /// Gauge: number of `--p2p-trust-bundle-signing-key` entries
    /// successfully parsed at startup. 0 when no flag was supplied.
    pqc_trust_bundle_signing_keys_configured: AtomicU64,

    // ------------------------------------------------------------------
    // Run 055 — anti-rollback persistence for signed trust bundles.
    //   qbind_p2p_pqc_trust_bundle_sequence_highest
    //       (gauge; mirrors the persisted highest_sequence after a
    //       successful startup; 0 when no bundle was loaded or no
    //       persistence file exists yet)
    //   qbind_p2p_pqc_trust_bundle_sequence_rollback_rejected_total
    //       (counter; bumped when a load attempt is rejected because
    //       its sequence is strictly lower than the persisted highest.
    //       In the binary's fail-closed startup path the process
    //       exits before /metrics is scraped, so this counter is
    //       primarily observed through unit/integration tests today.)
    //   qbind_p2p_pqc_trust_bundle_sequence_equal_fingerprint_mismatch_total
    //       (counter; bumped when a load attempt is rejected because
    //       its sequence equals the persisted highest but its
    //       canonical fingerprint differs — equivocation guard.)
    //   qbind_p2p_pqc_trust_bundle_sequence_persist_failures_total
    //       (counter; bumped on any I/O / serialise / rename failure
    //       writing the sequence record. Fail-closed; the bundle is
    //       NOT accepted if its sequence cannot be persisted.)
    // ------------------------------------------------------------------
    pqc_trust_bundle_sequence_highest: AtomicU64,
    pqc_trust_bundle_sequence_rollback_rejected_total: AtomicU64,
    pqc_trust_bundle_sequence_equal_fingerprint_mismatch_total: AtomicU64,
    pqc_trust_bundle_sequence_persist_failures_total: AtomicU64,

    // ------------------------------------------------------------------
    // Run 057 — trust-bundle activation epoch/height gating.
    //   qbind_p2p_pqc_trust_bundle_activation_height_required
    //       (gauge; highest `activation_height` declared by the most
    //       recent loaded bundle across bundle-level and per-root
    //       gates; 0 means no `activation_height` was declared
    //       anywhere in the loaded bundle.)
    //   qbind_p2p_pqc_trust_bundle_activation_height_current
    //       (gauge; runtime current_height supplied to the activation
    //       gate at the most recent bundle load; 0 means no height
    //       source was supplied.)
    //   qbind_p2p_pqc_trust_bundle_activation_epoch_required
    //       (gauge; highest `activation_epoch` declared by the most
    //       recent loaded bundle; 0 means no `activation_epoch` was
    //       declared anywhere in the loaded bundle.)
    //   qbind_p2p_pqc_trust_bundle_activation_epoch_current
    //       (gauge; runtime current_epoch supplied to the activation
    //       gate at the most recent bundle load; 0 means no epoch
    //       source was supplied.)
    //   qbind_p2p_pqc_trust_bundle_activation_rejected_total
    //       (counter; bumped exactly once per startup load attempt
    //       that fails the activation gate — either future-dated
    //       gate or runtime-source-unavailable. In the binary's
    //       fail-closed startup path the process exits before
    //       /metrics is scraped, so this counter is observed
    //       primarily through unit/integration tests today.)
    // ------------------------------------------------------------------
    pqc_trust_bundle_activation_height_required: AtomicU64,
    pqc_trust_bundle_activation_height_current: AtomicU64,
    pqc_trust_bundle_activation_epoch_required: AtomicU64,
    pqc_trust_bundle_activation_epoch_current: AtomicU64,
    pqc_trust_bundle_activation_rejected_total: AtomicU64,

    // ------------------------------------------------------------------
    // Run 072 — production-honest P2P session-eviction hook metrics.
    //
    //   qbind_p2p_session_eviction_attempt_total
    //       (counter; +1 per `P2pSessionEvictor::evict_all_sessions`
    //       call, regardless of outcome — including calls that
    //       return `EvictionError::UnsupportedSessionEviction`)
    //   qbind_p2p_session_eviction_success_total
    //       (counter; +1 per call that returned
    //       `Ok(EvictionReport)` AND `report.is_full_success()`)
    //   qbind_p2p_session_eviction_failure_total
    //       (counter; +1 per call that returned `Err(_)` OR
    //       `Ok(EvictionReport)` with `report.failed > 0`)
    //   qbind_p2p_session_eviction_sessions_evicted_total
    //       (counter; +N per call, where N is `report.evicted`)
    //
    // Discipline:
    // - These counters are bumped ONLY by code paths that actually
    //   invoke the Run 072 eviction hook. Run 069 reload-check and
    //   Run 070 validate-only never bump them (proven by the
    //   integration tests added in
    //   `tests/run_072_p2p_session_eviction_tests.rs`).
    // - The Run 070 production binary path still surfaces
    //   `ReloadApplyError::UnsupportedRuntimeContext` and exits before
    //   `/metrics` is bound, so these counters stay at zero in that
    //   path.
    // - No label cardinality: per-reason breakdowns are intentionally
    //   omitted in Run 072 (single source of truth: the operator log
    //   line printed via `EvictionReport::log_line`).
    // ------------------------------------------------------------------
    session_eviction_attempt_total: AtomicU64,
    session_eviction_success_total: AtomicU64,
    session_eviction_failure_total: AtomicU64,
    session_eviction_sessions_evicted_total: AtomicU64,

    // ------------------------------------------------------------------
    // Run 074 — long-running local operator-triggered live trust-bundle
    // reload-apply trigger metrics.
    //
    //   qbind_p2p_trust_bundle_live_reload_trigger_total
    //       (counter; +1 per SIGHUP / programmatic trigger entry to
    //       the Run 074 controller, regardless of outcome. A trigger
    //       that is short-circuited by the "already in progress"
    //       guard still counts as a trigger here.)
    //   qbind_p2p_trust_bundle_live_reload_apply_success_total
    //       (counter; +1 per trigger that reached
    //       `apply_validated_candidate_with_previous(ApplyLive)`
    //       returning `Ok(AppliedCandidate)`)
    //   qbind_p2p_trust_bundle_live_reload_apply_failure_total
    //       (counter; +1 per trigger that ended with a
    //       `ReloadApplyError` of any kind, INCLUDING fatal
    //       rollback-also-failed. Validation failures, swap
    //       failures, eviction failures, and commit failures are
    //       all counted here.)
    //   qbind_p2p_trust_bundle_live_reload_already_in_progress_total
    //       (counter; +1 per trigger that the "in progress" guard
    //       rejected because a previous trigger had not yet
    //       returned. This is the truthful concurrency-rejection
    //       counter the operator monitors for two-SIGHUPs-too-close
    //       cases.)
    //   qbind_p2p_trust_bundle_live_reload_sessions_evicted_total
    //       (counter; +N per successful trigger, where N is the
    //       Run 072 `AppliedCandidate::session_evictions` for that
    //       call. The matching Run 072
    //       `qbind_p2p_session_eviction_*` counters are also bumped
    //       by the underlying `TcpKemTlsP2pService` eviction call
    //       — Run 074 does not double-count there; this counter is
    //       a Run-074-specific cross-check that the eviction
    //       happened on the live-reload path specifically.)
    //   qbind_p2p_trust_bundle_live_reload_last_applied_sequence
    //       (gauge; set to the candidate's `sequence` on each
    //       successful apply. Reads zero if no successful apply has
    //       occurred yet in this process lifetime.)
    //
    // Discipline:
    // - These counters are bumped ONLY by code paths that actually
    //   invoke the Run 074 long-running-node trigger. Run 069
    //   reload-check, Run 070 validate-only, and the Run 073
    //   at-startup-time `--p2p-trust-bundle-reload-apply-path` hook
    //   never bump them.
    // - No label cardinality: per-reason and per-environment
    //   breakdowns are intentionally omitted (single source of
    //   truth: the operator log line printed by the controller).
    // ------------------------------------------------------------------
    live_reload_trigger_total: AtomicU64,
    live_reload_apply_success_total: AtomicU64,
    live_reload_apply_failure_total: AtomicU64,
    live_reload_already_in_progress_total: AtomicU64,
    live_reload_sessions_evicted_total: AtomicU64,
    live_reload_last_applied_sequence: AtomicU64,

    // ------------------------------------------------------------------
    // Run 076 — disabled-by-default peer/gossiped trust-bundle
    // candidate validation boundary counters. Every counter here
    // corresponds to the matching `PeerCandidateOutcome` variant of
    // `pqc_trust_peer_candidate::PeerCandidateValidator::try_accept`.
    // None of these counters can ever indicate that a peer-supplied
    // candidate was APPLIED to live trust state — by construction
    // (`PeerCandidateValidator` exposes no apply function and never
    // calls `LiveTrustApplyContext::*`). Per
    // `task/RUN_076_TASK.txt` §"Required metrics", there is
    // INTENTIONALLY NO `_applied_total` family on the Run 076 surface
    // so a future operator dashboard cannot mistake a validated
    // peer candidate for an applied one.
    //
    //   qbind_p2p_pqc_trust_bundle_peer_candidate_received_total
    //       (counter; +1 per `try_accept` entry, regardless of
    //       outcome. Bumped unconditionally — this is the truthful
    //       "we observed a candidate" signal, the same discipline as
    //       the Run 074 `trigger_total` counter.)
    //   qbind_p2p_pqc_trust_bundle_peer_candidate_validated_total
    //       (counter; +1 on `PeerCandidateOutcome::Validated`. Does
    //       NOT imply "applied"; the validator never applies. See
    //       the Run 076 evidence doc.)
    //   qbind_p2p_pqc_trust_bundle_peer_candidate_rejected_total
    //       (counter; +1 on `PeerCandidateOutcome::Rejected` —
    //       envelope-layer pre-crypto rejection, loader-layer
    //       validation failure, or declared-metadata mismatch.)
    //   qbind_p2p_pqc_trust_bundle_peer_candidate_dropped_oversize_total
    //       (counter; +1 on `PeerCandidateOutcome::Oversize`. The
    //       drop happens BEFORE any crypto runs and BEFORE any
    //       temp file is written.)
    //   qbind_p2p_pqc_trust_bundle_peer_candidate_rate_limited_total
    //       (counter; +1 on `PeerCandidateOutcome::RateLimited`.)
    //   qbind_p2p_pqc_trust_bundle_peer_candidate_duplicate_total
    //       (counter; +1 on `PeerCandidateOutcome::DuplicateSuppressed`.)
    //   qbind_p2p_pqc_trust_bundle_peer_candidate_disabled_total
    //       (counter; +1 on `PeerCandidateOutcome::Disabled`. The
    //       disabled-by-default outcome of the default-constructed
    //       validator. Operators monitoring this counter can confirm
    //       no caller mistakenly invoked the validator before opt-in.)
    //
    // Discipline:
    // - These counters are bumped ONLY by code paths that explicitly
    //   call `PeerCandidateValidator::record_outcome_on` (the
    //   matching `P2pMetrics` helper). The validator itself does NOT
    //   hold a `P2pMetrics` reference (Run 076 is library-pure); the
    //   caller (a future wire integration or a test harness) is
    //   responsible for the bump.
    // - No label cardinality.
    // - No `_applied_total` (intentional). See module doc.
    // ------------------------------------------------------------------
    peer_candidate_received_total: AtomicU64,
    peer_candidate_validated_total: AtomicU64,
    peer_candidate_rejected_total: AtomicU64,
    peer_candidate_dropped_oversize_total: AtomicU64,
    peer_candidate_rate_limited_total: AtomicU64,
    peer_candidate_duplicate_total: AtomicU64,
    peer_candidate_disabled_total: AtomicU64,

    // ------------------------------------------------------------------
    // Run 080 — disabled-by-default send-side / publisher counters
    // for the peer-candidate wire path. These are **send-side** mirror
    // of the seven Run 076 receive-side counters above. They are
    // bumped EXCLUSIVELY by the `LivePeerCandidateWirePublisher`
    // surface in `pqc_peer_candidate_wire.rs` and ONLY when an
    // operator has opted into the publisher via the required-together
    // hidden flag pair
    //   --p2p-trust-bundle-peer-candidate-wire-publish-enabled
    //   --p2p-trust-bundle-peer-candidate-wire-publish-path <PATH>
    //
    //   qbind_p2p_pqc_trust_bundle_peer_candidate_sent_total
    //       (counter; +1 per per-peer successful enqueue onto an
    //       authenticated peer's outbound raw-frame channel. Does
    //       NOT imply the peer accepted the frame — receive-side
    //       outcome lives on the receiver's `validated_total` /
    //       `rejected_total` Run 076 counters.)
    //   qbind_p2p_pqc_trust_bundle_peer_candidate_send_failure_total
    //       (counter; +1 per per-peer enqueue failure — bounded
    //       outbound queue full, peer disconnected, write loop
    //       terminated, raw channel closed.)
    //   qbind_p2p_pqc_trust_bundle_peer_candidate_send_no_peer_total
    //       (counter; +1 per `publish_once` call that observed
    //       zero authenticated peers within the bounded wait
    //       timeout. NO frame is enqueued in this case.)
    //   qbind_p2p_pqc_trust_bundle_peer_candidate_send_oversize_total
    //       (counter; +1 per `publish_once` call that refused to
    //       send because the operator-supplied envelope encoded
    //       to a frame that exceeded
    //       `MAX_PEER_CANDIDATE_WIRE_FRAME_BYTES`. The refusal
    //       happens BEFORE the raw frame is enqueued onto ANY
    //       peer's channel; no network traffic is emitted.)
    //
    // Discipline:
    // - INTENTIONALLY NO `_applied_total` family on the send
    //   surface — a sender that emits a frame does NOT imply the
    //   peer applied it, NOR does it imply the local node applied
    //   it (the publisher holds no `LiveTrustApplyContext`, no
    //   `LiveReloadController`, no `LivePqcTrustState` handle, and
    //   no sequence-write handle).
    // - INTENTIONALLY NO new metric family beyond these four
    //   send-side counters and the seven existing Run 076
    //   receive-side counters — no `peer_candidate_wire_*` family,
    //   no per-peer label cardinality.
    // - Bumped ONLY by `LivePeerCandidateWirePublisher::publish_once`
    //   and the helper `record_peer_candidate_send_*` setters
    //   below. The transport's raw send-channel does NOT bump
    //   these counters directly — that would couple the transport
    //   to the publisher's accounting and risk silent double-
    //   counting when other (non-Run-080) callers reuse the raw
    //   send-channel.
    // ------------------------------------------------------------------
    peer_candidate_sent_total: AtomicU64,
    peer_candidate_send_failure_total: AtomicU64,
    peer_candidate_send_no_peer_total: AtomicU64,
    peer_candidate_send_oversize_total: AtomicU64,

    // ------------------------------------------------------------------
    // Run 088 — disabled-by-default validation-before-rebroadcast
    // propagation prototype counters. These are distinct from Run 080
    // operator publish counters and still intentionally omit any
    // `_applied_total` family.
    // ------------------------------------------------------------------
    peer_candidate_propagation_attempt_total: AtomicU64,
    peer_candidate_propagation_sent_total: AtomicU64,
    peer_candidate_propagation_suppressed_duplicate_total: AtomicU64,
    peer_candidate_propagation_suppressed_invalid_total: AtomicU64,
    peer_candidate_propagation_rate_limited_total: AtomicU64,

    // ------------------------------------------------------------------
    // Run 362 — public DevNet abuse/DoS runtime wiring.
    //
    //   qbind_p2p_connection_rate_drop_total
    //       (counter; +1 each time the runtime-owned inbound
    //       connection-rate limiter
    //       (`public_devnet_abuse_dos_runtime::PublicDevnetAbuseDosRuntimeState`)
    //       refuses/drops an inbound connection in the `p2p_tcp`
    //       accept loop. Zero unless an operator explicitly enables
    //       and configures the connection-rate limiter — the default
    //       disabled profile never touches this counter.)
    //
    // Discipline:
    // - No label cardinality; no per-remote-address label (raw remote
    //   endpoints are never leaked into the metric).
    // - Bumped ONLY by
    //   `PublicDevnetAbuseDosRuntimeState::check_inbound` on the
    //   `ConnectionRateLimited` decision. An allowed / disabled /
    //   defensive-non-decision outcome never bumps it.
    // - Distinct from the per-peer message-rate `rate_limit_drop`
    //   family: that limits inbound MESSAGES per admitted peer; this
    //   limits inbound CONNECTIONS before admission.
    // ------------------------------------------------------------------
    connection_rate_drop_total: AtomicU64,
}

impl P2pMetrics {
    /// Create a new P2pMetrics instance.
    pub fn new() -> Self {
        Self::default()
    }

    /// Get current number of P2P connections.
    pub fn connections_current(&self) -> u64 {
        self.connections_current.load(Ordering::Relaxed)
    }

    /// Set current number of P2P connections.
    pub fn set_connections_current(&self, count: u64) {
        self.connections_current.store(count, Ordering::Relaxed);
    }

    /// R288: current value of the authoritative active-peer-publications total.
    ///
    /// R292 — downstream (external-crate) API boundary, enforced by rustdoc
    /// doctests run by `cargo test -p qbind-node --doc` (each doctest is compiled
    /// as a SEPARATE crate against qbind-node's public API — the downstream view).
    ///
    /// Positive control (runs): an ordinary downstream caller constructs the
    /// exporter, holds `Arc<P2pMetrics>`, and reads this public `u64`. This proves
    /// the imports, types and public read all work, so a failure of the negative
    /// guard below cannot be an unrelated compile error on the shared scaffolding.
    ///
    /// ```
    /// use qbind_node::NodeMetrics;
    /// let nm = NodeMetrics::new();
    /// let p = nm.p2p_arc();
    /// let v: u64 = p.active_peer_publications_total();
    /// assert_eq!(v, 0);
    /// ```
    ///
    /// Negative guard (R290 boundary): the WRITABLE counter handle
    /// [`P2pMetrics::active_peer_publications_counter`] is `pub(crate)` and must
    /// NOT be reachable from an external crate. The first line binds the PUBLIC
    /// read as a fn pointer (so the type import and public read are known to
    /// resolve); the snippet then fails to compile ONLY because obtaining the
    /// writable atomic is private. Verified by the R292 sensitivity mutation:
    /// widening the method to `pub` makes this snippet compile, which makes this
    /// `compile_fail` doctest FAIL. (On rustdoc 1.97.0 the `E0624` annotation is
    /// advisory — the toolchain does not enforce doctest error codes — so the
    /// guarantee rests on the passing positive control above and that mutation.)
    ///
    /// ```compile_fail,E0624
    /// use std::sync::atomic::AtomicU64;
    /// use std::sync::Arc;
    /// use qbind_node::P2pMetrics;
    /// let _read: fn(&P2pMetrics) -> u64 = P2pMetrics::active_peer_publications_total;
    /// fn probe(m: &P2pMetrics) -> Arc<AtomicU64> {
    ///     m.active_peer_publications_counter()
    /// }
    /// ```
    pub fn active_peer_publications_total(&self) -> u64 {
        self.active_peer_publications_total.load(Ordering::Relaxed)
    }

    /// R288: a clone of the shared `Arc<AtomicU64>` publications counter, to be
    /// installed into the transport registry via
    /// `TcpKemTlsP2pService::set_active_peer_publications_counter` so the
    /// insertion site increments the exact counter this exporter renders. No
    /// settable mirror exists; the value only moves via real insertions.
    ///
    /// R290: `pub(crate)` — this hands out a WRITABLE handle to the counter and
    /// is therefore not part of the public API. Only the in-crate builder
    /// (`P2pNodeBuilder::build`) uses it, to install the counter into the
    /// transport registry before the built service is shared. Downstream
    /// callers get the read-only `active_peer_publications_total(&self) -> u64`
    /// instead; there is no public accessor that yields a writable atomic.
    pub(crate) fn active_peer_publications_counter(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.active_peer_publications_total)
    }

    /// Get total bytes sent over P2P.
    pub fn bytes_sent_total(&self) -> u64 {
        self.bytes_sent_total.load(Ordering::Relaxed)
    }

    /// Increment total bytes sent.
    pub fn add_bytes_sent(&self, bytes: u64) {
        self.bytes_sent_total.fetch_add(bytes, Ordering::Relaxed);
    }

    /// Get total bytes received over P2P.
    pub fn bytes_received_total(&self) -> u64 {
        self.bytes_received_total.load(Ordering::Relaxed)
    }

    /// Increment total bytes received.
    pub fn add_bytes_received(&self, bytes: u64) {
        self.bytes_received_total
            .fetch_add(bytes, Ordering::Relaxed);
    }

    /// Increment sent message counter for a specific message kind.
    pub fn inc_message_sent(&self, kind: &str) {
        match kind {
            "consensus" => self.messages_sent_consensus.fetch_add(1, Ordering::Relaxed),
            "dag" => self.messages_sent_dag.fetch_add(1, Ordering::Relaxed),
            "control" => self.messages_sent_control.fetch_add(1, Ordering::Relaxed),
            _ => 0,
        };
    }

    /// Get sent message count for a specific kind.
    pub fn messages_sent_total(&self, kind: &str) -> u64 {
        match kind {
            "consensus" => self.messages_sent_consensus.load(Ordering::Relaxed),
            "dag" => self.messages_sent_dag.load(Ordering::Relaxed),
            "control" => self.messages_sent_control.load(Ordering::Relaxed),
            _ => 0,
        }
    }

    /// Increment received message counter for a specific message kind.
    pub fn inc_message_received(&self, kind: &str) {
        match kind {
            "consensus" => self
                .messages_received_consensus
                .fetch_add(1, Ordering::Relaxed),
            "dag" => self.messages_received_dag.fetch_add(1, Ordering::Relaxed),
            "control" => self
                .messages_received_control
                .fetch_add(1, Ordering::Relaxed),
            _ => 0,
        };
    }

    /// Get received message count for a specific kind.
    pub fn messages_received_total(&self, kind: &str) -> u64 {
        match kind {
            "consensus" => self.messages_received_consensus.load(Ordering::Relaxed),
            "dag" => self.messages_received_dag.load(Ordering::Relaxed),
            "control" => self.messages_received_control.load(Ordering::Relaxed),
            _ => 0,
        }
    }

    // ========================================================================
    // T205: Discovery and Liveness Metrics
    // ========================================================================

    /// Get current number of outbound peer connections.
    pub fn outbound_peers(&self) -> u64 {
        self.outbound_peers.load(Ordering::Relaxed)
    }

    /// Set current number of outbound peer connections.
    pub fn set_outbound_peers(&self, count: u64) {
        self.outbound_peers.store(count, Ordering::Relaxed);
    }

    /// Get current number of inbound peer connections.
    pub fn inbound_peers(&self) -> u64 {
        self.inbound_peers.load(Ordering::Relaxed)
    }

    /// Set current number of inbound peer connections.
    pub fn set_inbound_peers(&self, count: u64) {
        self.inbound_peers.store(count, Ordering::Relaxed);
    }

    /// Get current number of known peers in the peer table.
    pub fn known_peers(&self) -> u64 {
        self.known_peers.load(Ordering::Relaxed)
    }

    /// Set current number of known peers in the peer table.
    pub fn set_known_peers(&self, count: u64) {
        self.known_peers.store(count, Ordering::Relaxed);
    }

    /// Get whether discovery is enabled (0 or 1).
    pub fn discovery_enabled(&self) -> u64 {
        self.discovery_enabled.load(Ordering::Relaxed)
    }

    /// Set whether discovery is enabled.
    pub fn set_discovery_enabled(&self, enabled: bool) {
        self.discovery_enabled
            .store(if enabled { 1 } else { 0 }, Ordering::Relaxed);
    }

    /// Get total number of peers discovered via peer exchange.
    pub fn peer_discovered_total(&self) -> u64 {
        self.peer_discovered_total.load(Ordering::Relaxed)
    }

    /// Increment the peer discovered counter.
    pub fn inc_peer_discovered(&self) {
        self.peer_discovered_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Get total number of peers evicted due to liveness failure.
    pub fn peer_evicted_liveness_total(&self) -> u64 {
        self.peer_evicted_liveness_total.load(Ordering::Relaxed)
    }

    /// Increment the peer evicted (liveness) counter.
    pub fn inc_peer_evicted_liveness(&self) {
        self.peer_evicted_liveness_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Get total number of heartbeat Pings sent.
    pub fn heartbeat_sent_total(&self) -> u64 {
        self.heartbeat_sent_total.load(Ordering::Relaxed)
    }

    /// Increment the heartbeat sent counter.
    pub fn inc_heartbeat_sent(&self) {
        self.heartbeat_sent_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Get total number of heartbeats that failed.
    pub fn heartbeat_failed_total(&self) -> u64 {
        self.heartbeat_failed_total.load(Ordering::Relaxed)
    }

    /// Increment the heartbeat failed counter.
    pub fn inc_heartbeat_failed(&self) {
        self.heartbeat_failed_total.fetch_add(1, Ordering::Relaxed);
    }

    // ========================================================================
    // T206: Diversity (Anti-Eclipse) Metrics
    // ========================================================================

    /// Get current diversity mode (0=Off, 1=Warn, 2=Enforce).
    pub fn diversity_mode(&self) -> u64 {
        self.diversity_mode.load(Ordering::Relaxed)
    }

    /// Set current diversity mode.
    pub fn set_diversity_mode(&self, mode: u64) {
        self.diversity_mode.store(mode, Ordering::Relaxed);
    }

    /// Get current number of distinct outbound buckets.
    pub fn diversity_distinct_buckets(&self) -> u64 {
        self.diversity_distinct_buckets.load(Ordering::Relaxed)
    }

    /// Set current number of distinct outbound buckets.
    pub fn set_diversity_distinct_buckets(&self, count: u64) {
        self.diversity_distinct_buckets
            .store(count, Ordering::Relaxed);
    }

    /// Get current max bucket fraction of outbound peers (basis points).
    pub fn diversity_max_bucket_fraction_bps(&self) -> u64 {
        self.diversity_max_bucket_fraction_bps
            .load(Ordering::Relaxed)
    }

    /// Set current max bucket fraction.
    pub fn set_diversity_max_bucket_fraction_bps(&self, bps: u64) {
        self.diversity_max_bucket_fraction_bps
            .store(bps, Ordering::Relaxed);
    }

    /// Get total peers rejected due to /24 prefix limit.
    pub fn peer_rejected_prefix24_total(&self) -> u64 {
        self.peer_rejected_prefix24_total.load(Ordering::Relaxed)
    }

    /// Increment peers rejected due to /24 prefix limit.
    pub fn inc_peer_rejected_prefix24(&self) {
        self.peer_rejected_prefix24_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Get total peers rejected due to /16 prefix limit.
    pub fn peer_rejected_prefix16_total(&self) -> u64 {
        self.peer_rejected_prefix16_total.load(Ordering::Relaxed)
    }

    /// Increment peers rejected due to /16 prefix limit.
    pub fn inc_peer_rejected_prefix16(&self) {
        self.peer_rejected_prefix16_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Get total peers rejected due to max fraction limit.
    pub fn peer_rejected_max_fraction_total(&self) -> u64 {
        self.peer_rejected_max_fraction_total
            .load(Ordering::Relaxed)
    }

    /// Increment peers rejected due to max fraction limit.
    pub fn inc_peer_rejected_max_fraction(&self) {
        self.peer_rejected_max_fraction_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Record a peer rejection by reason.
    pub fn record_peer_rejected_diversity(&self, reason: &str) {
        match reason {
            "prefix24" => self.inc_peer_rejected_prefix24(),
            "prefix16" => self.inc_peer_rejected_prefix16(),
            "max_fraction" => self.inc_peer_rejected_max_fraction(),
            _ => {}
        }
    }

    /// Get total diversity violations in warn mode.
    pub fn diversity_violation_warn_total(&self) -> u64 {
        self.diversity_violation_warn_total.load(Ordering::Relaxed)
    }

    /// Increment diversity violations in warn mode.
    pub fn inc_diversity_violation_warn(&self) {
        self.diversity_violation_warn_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Get total diversity violations in enforce mode.
    pub fn diversity_violation_enforce_total(&self) -> u64 {
        self.diversity_violation_enforce_total
            .load(Ordering::Relaxed)
    }

    /// Increment diversity violations in enforce mode.
    pub fn inc_diversity_violation_enforce(&self) {
        self.diversity_violation_enforce_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Record a diversity violation by mode.
    pub fn record_diversity_violation(&self, mode: &str) {
        match mode {
            "warn" => self.inc_diversity_violation_warn(),
            "enforce" => self.inc_diversity_violation_enforce(),
            _ => {}
        }
    }

    // ========================================================================
    // T226: Enhanced Discovery and Liveness Metrics
    // ========================================================================

    /// Get total discovery exchanges attempted.
    pub fn discovery_exchange_total(&self) -> u64 {
        self.discovery_exchange_total.load(Ordering::Relaxed)
    }

    /// Record a discovery exchange result.
    pub fn record_discovery_exchange(&self, success: bool) {
        self.discovery_exchange_total
            .fetch_add(1, Ordering::Relaxed);
        if success {
            self.discovery_exchange_success
                .fetch_add(1, Ordering::Relaxed);
        } else {
            self.discovery_exchange_failure
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Get discovery exchange success count.
    pub fn discovery_exchange_success(&self) -> u64 {
        self.discovery_exchange_success.load(Ordering::Relaxed)
    }

    /// Get discovery exchange failure count.
    pub fn discovery_exchange_failure(&self) -> u64 {
        self.discovery_exchange_failure.load(Ordering::Relaxed)
    }

    /// Record a discovery dial attempt result.
    pub fn record_discovery_dial(&self, success: bool) {
        self.discovery_dial_attempt_total
            .fetch_add(1, Ordering::Relaxed);
        if success {
            self.discovery_dial_success.fetch_add(1, Ordering::Relaxed);
        } else {
            self.discovery_dial_failure.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Get total discovery dial attempts.
    pub fn discovery_dial_attempt_total(&self) -> u64 {
        self.discovery_dial_attempt_total.load(Ordering::Relaxed)
    }

    /// Get discovery dial success count.
    pub fn discovery_dial_success(&self) -> u64 {
        self.discovery_dial_success.load(Ordering::Relaxed)
    }

    /// Get discovery dial failure count.
    pub fn discovery_dial_failure(&self) -> u64 {
        self.discovery_dial_failure.load(Ordering::Relaxed)
    }

    /// Record heartbeat success (Pong received).
    pub fn record_heartbeat_success(&self) {
        self.heartbeat_success_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Get total successful heartbeats.
    pub fn heartbeat_success_total(&self) -> u64 {
        self.heartbeat_success_total.load(Ordering::Relaxed)
    }

    /// Record heartbeat timeout.
    pub fn record_heartbeat_timeout(&self) {
        self.heartbeat_timeout_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Get total heartbeat timeouts.
    pub fn heartbeat_timeout_total(&self) -> u64 {
        self.heartbeat_timeout_total.load(Ordering::Relaxed)
    }

    /// Update liveness score bucket counts based on current peer scores.
    ///
    /// # Arguments
    /// * `scores` - Slice of liveness scores (0-100) for all connected peers
    ///
    /// # Panics (debug mode only)
    /// Debug builds will panic if any score exceeds 100, which indicates a bug
    /// in score calculation logic.
    pub fn update_liveness_score_buckets(&self, scores: &[u8]) {
        let mut excellent = 0u64;
        let mut good = 0u64;
        let mut fair = 0u64;
        let mut poor = 0u64;
        let mut critical = 0u64;

        for &score in scores {
            // Debug assertion to catch invalid scores during development
            debug_assert!(
                score <= 100,
                "Invalid liveness score {}: scores must be 0-100",
                score
            );

            match score {
                90..=100 => excellent += 1,
                70..=89 => good += 1,
                50..=69 => fair += 1,
                30..=49 => poor += 1,
                0..=29 => critical += 1,
                _ => {
                    // Score > 100: log warning in release mode (debug asserts above)
                    #[cfg(not(debug_assertions))]
                    eprintln!(
                        "[T226] Warning: Invalid liveness score {} ignored (expected 0-100)",
                        score
                    );
                }
            }
        }

        self.liveness_score_bucket_excellent
            .store(excellent, Ordering::Relaxed);
        self.liveness_score_bucket_good
            .store(good, Ordering::Relaxed);
        self.liveness_score_bucket_fair
            .store(fair, Ordering::Relaxed);
        self.liveness_score_bucket_poor
            .store(poor, Ordering::Relaxed);
        self.liveness_score_bucket_critical
            .store(critical, Ordering::Relaxed);
    }

    /// Get count of peers with excellent liveness score (90-100).
    pub fn liveness_score_bucket_excellent(&self) -> u64 {
        self.liveness_score_bucket_excellent.load(Ordering::Relaxed)
    }

    /// Get count of peers with good liveness score (70-89).
    pub fn liveness_score_bucket_good(&self) -> u64 {
        self.liveness_score_bucket_good.load(Ordering::Relaxed)
    }

    /// Get count of peers with fair liveness score (50-69).
    pub fn liveness_score_bucket_fair(&self) -> u64 {
        self.liveness_score_bucket_fair.load(Ordering::Relaxed)
    }

    /// Get count of peers with poor liveness score (30-49).
    pub fn liveness_score_bucket_poor(&self) -> u64 {
        self.liveness_score_bucket_poor.load(Ordering::Relaxed)
    }

    /// Get count of peers with critical liveness score (0-29).
    pub fn liveness_score_bucket_critical(&self) -> u64 {
        self.liveness_score_bucket_critical.load(Ordering::Relaxed)
    }

    /// Set configuration metrics from P2pDiscoveryConfig and P2pLivenessConfig (T226).
    pub fn set_config_from_t226(
        &self,
        discovery_interval: u32,
        heartbeat_interval: u32,
        heartbeat_timeout: u32,
        max_failures: u32,
        target_outbound: u32,
        max_known: u32,
    ) {
        self.discovery_interval_secs
            .store(discovery_interval as u64, Ordering::Relaxed);
        self.heartbeat_interval_secs
            .store(heartbeat_interval as u64, Ordering::Relaxed);
        self.heartbeat_timeout_secs
            .store(heartbeat_timeout as u64, Ordering::Relaxed);
        self.max_heartbeat_failures
            .store(max_failures as u64, Ordering::Relaxed);
        self.target_outbound_peers
            .store(target_outbound as u64, Ordering::Relaxed);
        self.max_known_peers
            .store(max_known as u64, Ordering::Relaxed);
    }

    /// Get configured discovery interval in seconds.
    pub fn config_discovery_interval_secs(&self) -> u64 {
        self.discovery_interval_secs.load(Ordering::Relaxed)
    }

    /// Get configured heartbeat interval in seconds.
    pub fn config_heartbeat_interval_secs(&self) -> u64 {
        self.heartbeat_interval_secs.load(Ordering::Relaxed)
    }

    /// Get configured heartbeat timeout in seconds.
    pub fn config_heartbeat_timeout_secs(&self) -> u64 {
        self.heartbeat_timeout_secs.load(Ordering::Relaxed)
    }

    /// Get configured max heartbeat failures.
    pub fn config_max_heartbeat_failures(&self) -> u64 {
        self.max_heartbeat_failures.load(Ordering::Relaxed)
    }

    /// Get configured target outbound peers.
    pub fn config_target_outbound_peers(&self) -> u64 {
        self.target_outbound_peers.load(Ordering::Relaxed)
    }

    /// Get configured max known peers.
    pub fn config_max_known_peers(&self) -> u64 {
        self.max_known_peers.load(Ordering::Relaxed)
    }

    /// Format P2P metrics as Prometheus-compatible output.
    pub fn format_metrics(&self) -> String {
        let mut output = String::new();

        output.push_str("# P2P transport metrics (T172)\n");
        output.push_str(&format!(
            "qbind_p2p_connections_current {}\n",
            self.connections_current()
        ));
        output.push_str(&format!(
            "qbind_p2p_active_peer_publications_total {}\n",
            self.active_peer_publications_total()
        ));
        output.push_str(&format!(
            "qbind_p2p_bytes_sent_total {}\n",
            self.bytes_sent_total()
        ));
        output.push_str(&format!(
            "qbind_p2p_bytes_received_total {}\n",
            self.bytes_received_total()
        ));
        output.push_str(&format!(
            "qbind_p2p_messages_sent_total{{kind=\"consensus\"}} {}\n",
            self.messages_sent_total("consensus")
        ));
        output.push_str(&format!(
            "qbind_p2p_messages_sent_total{{kind=\"dag\"}} {}\n",
            self.messages_sent_total("dag")
        ));
        output.push_str(&format!(
            "qbind_p2p_messages_sent_total{{kind=\"control\"}} {}\n",
            self.messages_sent_total("control")
        ));
        output.push_str(&format!(
            "qbind_p2p_messages_received_total{{kind=\"consensus\"}} {}\n",
            self.messages_received_total("consensus")
        ));
        output.push_str(&format!(
            "qbind_p2p_messages_received_total{{kind=\"dag\"}} {}\n",
            self.messages_received_total("dag")
        ));
        output.push_str(&format!(
            "qbind_p2p_messages_received_total{{kind=\"control\"}} {}\n",
            self.messages_received_total("control")
        ));

        // T205: Discovery and liveness metrics
        output.push_str("\n# P2P discovery metrics (T205)\n");
        output.push_str(&format!(
            "qbind_p2p_outbound_peers {}\n",
            self.outbound_peers()
        ));
        output.push_str(&format!(
            "qbind_p2p_inbound_peers {}\n",
            self.inbound_peers()
        ));
        output.push_str(&format!("qbind_p2p_known_peers {}\n", self.known_peers()));
        output.push_str(&format!(
            "qbind_p2p_discovery_enabled {}\n",
            self.discovery_enabled()
        ));
        output.push_str(&format!(
            "qbind_p2p_peer_discovered_total {}\n",
            self.peer_discovered_total()
        ));
        output.push_str(&format!(
            "qbind_p2p_peer_evicted_total{{reason=\"liveness\"}} {}\n",
            self.peer_evicted_liveness_total()
        ));
        output.push_str(&format!(
            "qbind_p2p_heartbeat_sent_total {}\n",
            self.heartbeat_sent_total()
        ));
        output.push_str(&format!(
            "qbind_p2p_heartbeat_failed_total {}\n",
            self.heartbeat_failed_total()
        ));

        // T206: Diversity metrics
        output.push_str("\n# P2P diversity metrics (T206)\n");
        output.push_str(&format!(
            "qbind_p2p_diversity_mode {}\n",
            self.diversity_mode()
        ));
        output.push_str(&format!(
            "qbind_p2p_diversity_distinct_buckets {}\n",
            self.diversity_distinct_buckets()
        ));
        output.push_str(&format!(
            "qbind_p2p_diversity_max_bucket_fraction_bps {}\n",
            self.diversity_max_bucket_fraction_bps()
        ));
        output.push_str(&format!(
            "qbind_p2p_peer_rejected_diversity_total{{reason=\"prefix24\"}} {}\n",
            self.peer_rejected_prefix24_total()
        ));
        output.push_str(&format!(
            "qbind_p2p_peer_rejected_diversity_total{{reason=\"prefix16\"}} {}\n",
            self.peer_rejected_prefix16_total()
        ));
        output.push_str(&format!(
            "qbind_p2p_peer_rejected_diversity_total{{reason=\"max_fraction\"}} {}\n",
            self.peer_rejected_max_fraction_total()
        ));
        output.push_str(&format!(
            "qbind_p2p_diversity_violation_total{{mode=\"warn\"}} {}\n",
            self.diversity_violation_warn_total()
        ));
        output.push_str(&format!(
            "qbind_p2p_diversity_violation_total{{mode=\"enforce\"}} {}\n",
            self.diversity_violation_enforce_total()
        ));

        // T226: Enhanced discovery and liveness metrics
        output.push_str("\n# P2P discovery and liveness metrics (T226)\n");
        output.push_str(&format!(
            "qbind_p2p_discovery_exchange_total {}\n",
            self.discovery_exchange_total()
        ));
        output.push_str(&format!(
            "qbind_p2p_discovery_exchange_success_total {}\n",
            self.discovery_exchange_success()
        ));
        output.push_str(&format!(
            "qbind_p2p_discovery_exchange_failure_total {}\n",
            self.discovery_exchange_failure()
        ));
        output.push_str(&format!(
            "qbind_p2p_discovery_dial_attempt_total {}\n",
            self.discovery_dial_attempt_total()
        ));
        output.push_str(&format!(
            "qbind_p2p_discovery_dial_success_total {}\n",
            self.discovery_dial_success()
        ));
        output.push_str(&format!(
            "qbind_p2p_discovery_dial_failure_total {}\n",
            self.discovery_dial_failure()
        ));
        output.push_str(&format!(
            "qbind_p2p_heartbeat_success_total {}\n",
            self.heartbeat_success_total()
        ));
        output.push_str(&format!(
            "qbind_p2p_heartbeat_timeout_total {}\n",
            self.heartbeat_timeout_total()
        ));

        // T226: Liveness score bucket distribution
        output.push_str(&format!(
            "qbind_p2p_liveness_score_bucket{{range=\"excellent\"}} {}\n",
            self.liveness_score_bucket_excellent()
        ));
        output.push_str(&format!(
            "qbind_p2p_liveness_score_bucket{{range=\"good\"}} {}\n",
            self.liveness_score_bucket_good()
        ));
        output.push_str(&format!(
            "qbind_p2p_liveness_score_bucket{{range=\"fair\"}} {}\n",
            self.liveness_score_bucket_fair()
        ));
        output.push_str(&format!(
            "qbind_p2p_liveness_score_bucket{{range=\"poor\"}} {}\n",
            self.liveness_score_bucket_poor()
        ));
        output.push_str(&format!(
            "qbind_p2p_liveness_score_bucket{{range=\"critical\"}} {}\n",
            self.liveness_score_bucket_critical()
        ));

        // T226: Configuration gauges
        output.push_str(&format!(
            "qbind_p2p_config_discovery_interval_secs {}\n",
            self.config_discovery_interval_secs()
        ));
        output.push_str(&format!(
            "qbind_p2p_config_heartbeat_interval_secs {}\n",
            self.config_heartbeat_interval_secs()
        ));
        output.push_str(&format!(
            "qbind_p2p_config_heartbeat_timeout_secs {}\n",
            self.config_heartbeat_timeout_secs()
        ));
        output.push_str(&format!(
            "qbind_p2p_config_max_heartbeat_failures {}\n",
            self.config_max_heartbeat_failures()
        ));
        output.push_str(&format!(
            "qbind_p2p_config_target_outbound_peers {}\n",
            self.config_target_outbound_peers()
        ));
        output.push_str(&format!(
            "qbind_p2p_config_max_known_peers {}\n",
            self.config_max_known_peers()
        ));

        // Run 037: PQC root-key distribution observability.
        output.push_str(&format!(
            "qbind_p2p_pqc_root_mode {}\n",
            self.pqc_root_mode()
        ));
        output.push_str(&format!(
            "qbind_p2p_pqc_roots_configured {}\n",
            self.pqc_roots_configured()
        ));
        output.push_str(&format!(
            "qbind_p2p_pqc_cert_verify_accepted_total {}\n",
            self.pqc_cert_verify_accepted_total()
        ));
        output.push_str(&format!(
            "qbind_p2p_pqc_cert_verify_rejected_total {}\n",
            self.pqc_cert_verify_rejected_total()
        ));
        output.push_str(&format!(
            "qbind_p2p_pqc_cert_rejected_unknown_root_total {}\n",
            self.pqc_cert_rejected_unknown_root_total()
        ));
        output.push_str(&format!(
            "qbind_p2p_pqc_cert_rejected_wrong_suite_total {}\n",
            self.pqc_cert_rejected_wrong_suite_total()
        ));
        output.push_str(&format!(
            "qbind_p2p_pqc_cert_rejected_bad_signature_total {}\n",
            self.pqc_cert_rejected_bad_signature_total()
        ));
        output.push_str(&format!(
            "qbind_p2p_pqc_cert_rejected_validator_mismatch_total {}\n",
            self.pqc_cert_rejected_validator_mismatch_total()
        ));
        output.push_str(&format!(
            "qbind_p2p_pqc_cert_rejected_malformed_total {}\n",
            self.pqc_cert_rejected_malformed_total()
        ));
        output.push_str(&format!(
            "qbind_p2p_pqc_cert_rejected_expired_total {}\n",
            self.pqc_cert_rejected_expired_total()
        ));
        // Run 052: leaf-cert revocation enforcement counter.
        output.push_str(&format!(
            "qbind_p2p_pqc_cert_verify_rejected_revoked_total {}\n",
            self.pqc_cert_verify_rejected_revoked_total()
        ));

        // Run 050: PQC trust-anchor bundle observability.
        output.push_str(&format!(
            "qbind_p2p_pqc_trust_bundle_loaded {}\n",
            self.pqc_trust_bundle_loaded()
        ));
        output.push_str(&format!(
            "qbind_p2p_pqc_trust_bundle_environment {}\n",
            self.pqc_trust_bundle_environment()
        ));
        output.push_str(&format!(
            "qbind_p2p_pqc_trust_bundle_active_roots {}\n",
            self.pqc_trust_bundle_active_roots()
        ));
        output.push_str(&format!(
            "qbind_p2p_pqc_trust_bundle_revoked_roots {}\n",
            self.pqc_trust_bundle_revoked_roots()
        ));
        // Run 062: revocation activation-gate gauges. Counts are
        // populated at startup (sticky for the rest of the process
        // lifetime) and reflect the active vs. pending split applied
        // by `LoadedTrustBundle` after the revocation-entry
        // activation_height gate runs. `_configured_total` counts
        // every revocation entry in the underlying bundle envelope
        // (active + pending + any `effective_from`-future entries).
        // `_active_total` and `_pending_total` are root+leaf summed.
        output.push_str(&format!(
            "qbind_p2p_pqc_trust_bundle_revocations_configured_total {}\n",
            self.pqc_trust_bundle_revocations_configured_total()
        ));
        output.push_str(&format!(
            "qbind_p2p_pqc_trust_bundle_revocations_active_total {}\n",
            self.pqc_trust_bundle_revocations_active_total()
        ));
        output.push_str(&format!(
            "qbind_p2p_pqc_trust_bundle_revocations_pending_total {}\n",
            self.pqc_trust_bundle_revocations_pending_total()
        ));
        output.push_str(&format!(
            "qbind_p2p_pqc_trust_bundle_revocations_root_active {}\n",
            self.pqc_trust_bundle_revocations_root_active()
        ));
        output.push_str(&format!(
            "qbind_p2p_pqc_trust_bundle_revocations_root_pending {}\n",
            self.pqc_trust_bundle_revocations_root_pending()
        ));
        output.push_str(&format!(
            "qbind_p2p_pqc_trust_bundle_revocations_leaf_active {}\n",
            self.pqc_trust_bundle_revocations_leaf_active()
        ));
        output.push_str(&format!(
            "qbind_p2p_pqc_trust_bundle_revocations_leaf_pending {}\n",
            self.pqc_trust_bundle_revocations_leaf_pending()
        ));
        output.push_str(&format!(
            "qbind_p2p_pqc_trust_bundle_sequence {}\n",
            self.pqc_trust_bundle_sequence()
        ));

        // Run 051: PQC trust-bundle ML-DSA-44 signed-bundle metrics.
        output.push_str(&format!(
            "qbind_p2p_pqc_trust_bundle_signature_verified_total {}\n",
            self.pqc_trust_bundle_signature_verified_total()
        ));
        output.push_str(&format!(
            "qbind_p2p_pqc_trust_bundle_signature_rejected_total {}\n",
            self.pqc_trust_bundle_signature_rejected_total()
        ));
        output.push_str(&format!(
            "qbind_p2p_pqc_trust_bundle_signing_keys_configured {}\n",
            self.pqc_trust_bundle_signing_keys_configured()
        ));

        // Run 055: anti-rollback persistence metrics for signed trust
        // bundles. Each name appears exactly once in the rendered
        // body (asserted by `pqc_trust_bundle_sequence_metrics_render_once`).
        output.push_str(&format!(
            "qbind_p2p_pqc_trust_bundle_sequence_highest {}\n",
            self.pqc_trust_bundle_sequence_highest()
        ));
        output.push_str(&format!(
            "qbind_p2p_pqc_trust_bundle_sequence_rollback_rejected_total {}\n",
            self.pqc_trust_bundle_sequence_rollback_rejected_total()
        ));
        output.push_str(&format!(
            "qbind_p2p_pqc_trust_bundle_sequence_equal_fingerprint_mismatch_total {}\n",
            self.pqc_trust_bundle_sequence_equal_fingerprint_mismatch_total()
        ));
        output.push_str(&format!(
            "qbind_p2p_pqc_trust_bundle_sequence_persist_failures_total {}\n",
            self.pqc_trust_bundle_sequence_persist_failures_total()
        ));

        // Run 057: trust-bundle activation epoch/height gating metrics.
        // Each name appears exactly once in the rendered body
        // (asserted by `pqc_trust_bundle_activation_metrics_render_once`).
        output.push_str(&format!(
            "qbind_p2p_pqc_trust_bundle_activation_height_required {}\n",
            self.pqc_trust_bundle_activation_height_required()
        ));
        output.push_str(&format!(
            "qbind_p2p_pqc_trust_bundle_activation_height_current {}\n",
            self.pqc_trust_bundle_activation_height_current()
        ));
        output.push_str(&format!(
            "qbind_p2p_pqc_trust_bundle_activation_epoch_required {}\n",
            self.pqc_trust_bundle_activation_epoch_required()
        ));
        output.push_str(&format!(
            "qbind_p2p_pqc_trust_bundle_activation_epoch_current {}\n",
            self.pqc_trust_bundle_activation_epoch_current()
        ));
        output.push_str(&format!(
            "qbind_p2p_pqc_trust_bundle_activation_rejected_total {}\n",
            self.pqc_trust_bundle_activation_rejected_total()
        ));

        // Run 072 — P2P session-eviction hook counters.
        // Each name appears exactly once in the rendered body
        // (asserted by `session_eviction_metrics_render_once_in_format_metrics`).
        output.push_str(&format!(
            "qbind_p2p_session_eviction_attempt_total {}\n",
            self.session_eviction_attempt_total()
        ));
        output.push_str(&format!(
            "qbind_p2p_session_eviction_success_total {}\n",
            self.session_eviction_success_total()
        ));
        output.push_str(&format!(
            "qbind_p2p_session_eviction_failure_total {}\n",
            self.session_eviction_failure_total()
        ));
        output.push_str(&format!(
            "qbind_p2p_session_eviction_sessions_evicted_total {}\n",
            self.session_eviction_sessions_evicted_total()
        ));

        // Run 074 — long-running local operator-triggered live
        // trust-bundle reload-apply trigger counters. Each name
        // appears exactly once in the rendered body (asserted by
        // `live_reload_metrics_render_once_in_format_metrics`).
        output.push_str(&format!(
            "qbind_p2p_trust_bundle_live_reload_trigger_total {}\n",
            self.live_reload_trigger_total()
        ));
        output.push_str(&format!(
            "qbind_p2p_trust_bundle_live_reload_apply_success_total {}\n",
            self.live_reload_apply_success_total()
        ));
        output.push_str(&format!(
            "qbind_p2p_trust_bundle_live_reload_apply_failure_total {}\n",
            self.live_reload_apply_failure_total()
        ));
        output.push_str(&format!(
            "qbind_p2p_trust_bundle_live_reload_already_in_progress_total {}\n",
            self.live_reload_already_in_progress_total()
        ));
        output.push_str(&format!(
            "qbind_p2p_trust_bundle_live_reload_sessions_evicted_total {}\n",
            self.live_reload_sessions_evicted_total()
        ));
        output.push_str(&format!(
            "qbind_p2p_trust_bundle_live_reload_last_applied_sequence {}\n",
            self.live_reload_last_applied_sequence()
        ));

        // Run 076 — disabled-by-default peer/gossiped trust-bundle
        // candidate validation boundary counters. Each name appears
        // exactly once in the rendered body (asserted by
        // `peer_candidate_metrics_render_once_in_format_metrics`).
        // Intentional absence of `_applied_total` — see
        // P2pMetrics doc comment on the Run 076 block.
        output.push_str(&format!(
            "qbind_p2p_pqc_trust_bundle_peer_candidate_received_total {}\n",
            self.peer_candidate_received_total()
        ));
        output.push_str(&format!(
            "qbind_p2p_pqc_trust_bundle_peer_candidate_validated_total {}\n",
            self.peer_candidate_validated_total()
        ));
        output.push_str(&format!(
            "qbind_p2p_pqc_trust_bundle_peer_candidate_rejected_total {}\n",
            self.peer_candidate_rejected_total()
        ));
        output.push_str(&format!(
            "qbind_p2p_pqc_trust_bundle_peer_candidate_dropped_oversize_total {}\n",
            self.peer_candidate_dropped_oversize_total()
        ));
        output.push_str(&format!(
            "qbind_p2p_pqc_trust_bundle_peer_candidate_rate_limited_total {}\n",
            self.peer_candidate_rate_limited_total()
        ));
        output.push_str(&format!(
            "qbind_p2p_pqc_trust_bundle_peer_candidate_duplicate_total {}\n",
            self.peer_candidate_duplicate_total()
        ));
        output.push_str(&format!(
            "qbind_p2p_pqc_trust_bundle_peer_candidate_disabled_total {}\n",
            self.peer_candidate_disabled_total()
        ));

        // Run 080 — disabled-by-default SEND-side counters for the
        // peer-candidate wire path. Intentionally NO `_applied_total`
        // family: a sender that emits a frame does NOT imply the
        // peer applied it, NOR does it imply the local node applied
        // it. Each name appears exactly once in the rendered body
        // (asserted by
        // `peer_candidate_send_metrics_render_once_in_format_metrics`).
        output.push_str(&format!(
            "qbind_p2p_pqc_trust_bundle_peer_candidate_sent_total {}\n",
            self.peer_candidate_sent_total()
        ));
        output.push_str(&format!(
            "qbind_p2p_pqc_trust_bundle_peer_candidate_send_failure_total {}\n",
            self.peer_candidate_send_failure_total()
        ));
        output.push_str(&format!(
            "qbind_p2p_pqc_trust_bundle_peer_candidate_send_no_peer_total {}\n",
            self.peer_candidate_send_no_peer_total()
        ));
        output.push_str(&format!(
            "qbind_p2p_pqc_trust_bundle_peer_candidate_send_oversize_total {}\n",
            self.peer_candidate_send_oversize_total()
        ));

        output.push_str(&format!(
            "qbind_p2p_pqc_trust_bundle_peer_candidate_propagation_attempt_total {}\n",
            self.peer_candidate_propagation_attempt_total()
        ));
        output.push_str(&format!(
            "qbind_p2p_pqc_trust_bundle_peer_candidate_propagation_sent_total {}\n",
            self.peer_candidate_propagation_sent_total()
        ));
        output.push_str(&format!(
            "qbind_p2p_pqc_trust_bundle_peer_candidate_propagation_suppressed_duplicate_total {}\n",
            self.peer_candidate_propagation_suppressed_duplicate_total()
        ));
        output.push_str(&format!(
            "qbind_p2p_pqc_trust_bundle_peer_candidate_propagation_suppressed_invalid_total {}\n",
            self.peer_candidate_propagation_suppressed_invalid_total()
        ));
        output.push_str(&format!(
            "qbind_p2p_pqc_trust_bundle_peer_candidate_propagation_rate_limited_total {}\n",
            self.peer_candidate_propagation_rate_limited_total()
        ));

        // Run 362 — runtime-owned inbound connection-rate drop counter. Zero
        // unless an operator explicitly enables the connection-rate limiter.
        output.push_str(&format!(
            "qbind_p2p_connection_rate_drop_total {}\n",
            self.connection_rate_drop_total()
        ));

        output
    }

    // ------------------------------------------------------------------
    // Run 037 (C4 piece (c)) accessors.
    // ------------------------------------------------------------------

    /// 0 = test-grade DummySig, 1 = pqc-static-root.
    pub fn pqc_root_mode(&self) -> u64 {
        self.pqc_root_mode.load(Ordering::Relaxed)
    }
    pub fn set_pqc_root_mode(&self, mode: u64) {
        self.pqc_root_mode.store(mode, Ordering::Relaxed);
    }

    pub fn pqc_roots_configured(&self) -> u64 {
        self.pqc_roots_configured.load(Ordering::Relaxed)
    }
    pub fn set_pqc_roots_configured(&self, n: u64) {
        self.pqc_roots_configured.store(n, Ordering::Relaxed);
    }

    pub fn pqc_cert_verify_accepted_total(&self) -> u64 {
        self.pqc_cert_verify_accepted_total.load(Ordering::Relaxed)
    }
    pub fn inc_pqc_cert_verify_accepted(&self) {
        self.pqc_cert_verify_accepted_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn pqc_cert_verify_rejected_total(&self) -> u64 {
        self.pqc_cert_verify_rejected_total.load(Ordering::Relaxed)
    }
    pub fn inc_pqc_cert_verify_rejected_unknown_root(&self) {
        self.pqc_cert_verify_rejected_total
            .fetch_add(1, Ordering::Relaxed);
        self.pqc_cert_rejected_unknown_root_total
            .fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_pqc_cert_verify_rejected_wrong_suite(&self) {
        self.pqc_cert_verify_rejected_total
            .fetch_add(1, Ordering::Relaxed);
        self.pqc_cert_rejected_wrong_suite_total
            .fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_pqc_cert_verify_rejected_bad_signature(&self) {
        self.pqc_cert_verify_rejected_total
            .fetch_add(1, Ordering::Relaxed);
        self.pqc_cert_rejected_bad_signature_total
            .fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_pqc_cert_verify_rejected_validator_mismatch(&self) {
        self.pqc_cert_verify_rejected_total
            .fetch_add(1, Ordering::Relaxed);
        self.pqc_cert_rejected_validator_mismatch_total
            .fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_pqc_cert_verify_rejected_malformed(&self) {
        self.pqc_cert_verify_rejected_total
            .fetch_add(1, Ordering::Relaxed);
        self.pqc_cert_rejected_malformed_total
            .fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_pqc_cert_verify_rejected_expired(&self) {
        self.pqc_cert_verify_rejected_total
            .fetch_add(1, Ordering::Relaxed);
        self.pqc_cert_rejected_expired_total
            .fetch_add(1, Ordering::Relaxed);
    }
    /// Run 052: bump the leaf-cert revocation rejection counter.
    /// Per the same Run 037/044 contract used by the other per-reason
    /// `inc_*` setters above, this also bumps the aggregate
    /// `pqc_cert_verify_rejected_total` exactly once. Called by the
    /// `CertVerifyMetricsSink` adapter only at the live verification
    /// boundary (see `parse_and_verify_client_cert` and
    /// `ClientHandshake::handle_server_accept` in `qbind-net`); never
    /// bumped on the legacy DummySig / non-PQC path because that path
    /// installs no sink at all (Run 044 contract).
    pub fn inc_pqc_cert_verify_rejected_revoked(&self) {
        self.pqc_cert_verify_rejected_total
            .fetch_add(1, Ordering::Relaxed);
        self.pqc_cert_rejected_revoked_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn pqc_cert_rejected_unknown_root_total(&self) -> u64 {
        self.pqc_cert_rejected_unknown_root_total
            .load(Ordering::Relaxed)
    }
    pub fn pqc_cert_rejected_wrong_suite_total(&self) -> u64 {
        self.pqc_cert_rejected_wrong_suite_total
            .load(Ordering::Relaxed)
    }
    pub fn pqc_cert_rejected_bad_signature_total(&self) -> u64 {
        self.pqc_cert_rejected_bad_signature_total
            .load(Ordering::Relaxed)
    }
    pub fn pqc_cert_rejected_validator_mismatch_total(&self) -> u64 {
        self.pqc_cert_rejected_validator_mismatch_total
            .load(Ordering::Relaxed)
    }
    pub fn pqc_cert_rejected_malformed_total(&self) -> u64 {
        self.pqc_cert_rejected_malformed_total
            .load(Ordering::Relaxed)
    }
    pub fn pqc_cert_rejected_expired_total(&self) -> u64 {
        self.pqc_cert_rejected_expired_total.load(Ordering::Relaxed)
    }
    /// Run 052 sub-counter accessor.
    pub fn pqc_cert_verify_rejected_revoked_total(&self) -> u64 {
        self.pqc_cert_rejected_revoked_total.load(Ordering::Relaxed)
    }

    // Run 050 trust-bundle gauges.
    pub fn pqc_trust_bundle_loaded(&self) -> u64 {
        self.pqc_trust_bundle_loaded.load(Ordering::Relaxed)
    }
    pub fn set_pqc_trust_bundle_loaded(&self, v: u64) {
        self.pqc_trust_bundle_loaded.store(v, Ordering::Relaxed);
    }
    pub fn pqc_trust_bundle_environment(&self) -> u64 {
        self.pqc_trust_bundle_environment.load(Ordering::Relaxed)
    }
    pub fn set_pqc_trust_bundle_environment(&self, v: u64) {
        self.pqc_trust_bundle_environment.store(v, Ordering::Relaxed);
    }
    pub fn pqc_trust_bundle_active_roots(&self) -> u64 {
        self.pqc_trust_bundle_active_roots.load(Ordering::Relaxed)
    }
    pub fn set_pqc_trust_bundle_active_roots(&self, v: u64) {
        self.pqc_trust_bundle_active_roots.store(v, Ordering::Relaxed);
    }
    pub fn pqc_trust_bundle_revoked_roots(&self) -> u64 {
        self.pqc_trust_bundle_revoked_roots.load(Ordering::Relaxed)
    }
    pub fn set_pqc_trust_bundle_revoked_roots(&self, v: u64) {
        self.pqc_trust_bundle_revoked_roots.store(v, Ordering::Relaxed);
    }
    // Run 062 revocation-activation gauges.
    pub fn pqc_trust_bundle_revocations_configured_total(&self) -> u64 {
        self.pqc_trust_bundle_revocations_configured_total
            .load(Ordering::Relaxed)
    }
    pub fn set_pqc_trust_bundle_revocations_configured_total(&self, v: u64) {
        self.pqc_trust_bundle_revocations_configured_total
            .store(v, Ordering::Relaxed);
    }
    pub fn pqc_trust_bundle_revocations_active_total(&self) -> u64 {
        self.pqc_trust_bundle_revocations_active_total
            .load(Ordering::Relaxed)
    }
    pub fn set_pqc_trust_bundle_revocations_active_total(&self, v: u64) {
        self.pqc_trust_bundle_revocations_active_total
            .store(v, Ordering::Relaxed);
    }
    pub fn pqc_trust_bundle_revocations_pending_total(&self) -> u64 {
        self.pqc_trust_bundle_revocations_pending_total
            .load(Ordering::Relaxed)
    }
    pub fn set_pqc_trust_bundle_revocations_pending_total(&self, v: u64) {
        self.pqc_trust_bundle_revocations_pending_total
            .store(v, Ordering::Relaxed);
    }
    pub fn pqc_trust_bundle_revocations_root_active(&self) -> u64 {
        self.pqc_trust_bundle_revocations_root_active
            .load(Ordering::Relaxed)
    }
    pub fn set_pqc_trust_bundle_revocations_root_active(&self, v: u64) {
        self.pqc_trust_bundle_revocations_root_active
            .store(v, Ordering::Relaxed);
    }
    pub fn pqc_trust_bundle_revocations_root_pending(&self) -> u64 {
        self.pqc_trust_bundle_revocations_root_pending
            .load(Ordering::Relaxed)
    }
    pub fn set_pqc_trust_bundle_revocations_root_pending(&self, v: u64) {
        self.pqc_trust_bundle_revocations_root_pending
            .store(v, Ordering::Relaxed);
    }
    pub fn pqc_trust_bundle_revocations_leaf_active(&self) -> u64 {
        self.pqc_trust_bundle_revocations_leaf_active
            .load(Ordering::Relaxed)
    }
    pub fn set_pqc_trust_bundle_revocations_leaf_active(&self, v: u64) {
        self.pqc_trust_bundle_revocations_leaf_active
            .store(v, Ordering::Relaxed);
    }
    pub fn pqc_trust_bundle_revocations_leaf_pending(&self) -> u64 {
        self.pqc_trust_bundle_revocations_leaf_pending
            .load(Ordering::Relaxed)
    }
    pub fn set_pqc_trust_bundle_revocations_leaf_pending(&self, v: u64) {
        self.pqc_trust_bundle_revocations_leaf_pending
            .store(v, Ordering::Relaxed);
    }
    pub fn pqc_trust_bundle_sequence(&self) -> u64 {
        self.pqc_trust_bundle_sequence.load(Ordering::Relaxed)
    }
    pub fn set_pqc_trust_bundle_sequence(&self, v: u64) {
        self.pqc_trust_bundle_sequence.store(v, Ordering::Relaxed);
    }

    // ------------------------------------------------------------------
    // Run 051: signed-bundle verification counters.
    // ------------------------------------------------------------------
    pub fn pqc_trust_bundle_signature_verified_total(&self) -> u64 {
        self.pqc_trust_bundle_signature_verified_total
            .load(Ordering::Relaxed)
    }
    /// Increments the verified counter by exactly one. Called only
    /// after a real, successful ML-DSA-44 signature verification.
    pub fn inc_pqc_trust_bundle_signature_verified(&self) {
        self.pqc_trust_bundle_signature_verified_total
            .fetch_add(1, Ordering::Relaxed);
    }
    pub fn pqc_trust_bundle_signature_rejected_total(&self) -> u64 {
        self.pqc_trust_bundle_signature_rejected_total
            .load(Ordering::Relaxed)
    }
    /// Increments the rejected counter by exactly one. Called only
    /// on a real signed-bundle envelope rejection (missing key, bad
    /// signature, malformed, unsupported suite, suite mismatch).
    pub fn inc_pqc_trust_bundle_signature_rejected(&self) {
        self.pqc_trust_bundle_signature_rejected_total
            .fetch_add(1, Ordering::Relaxed);
    }
    pub fn pqc_trust_bundle_signing_keys_configured(&self) -> u64 {
        self.pqc_trust_bundle_signing_keys_configured
            .load(Ordering::Relaxed)
    }
    pub fn set_pqc_trust_bundle_signing_keys_configured(&self, v: u64) {
        self.pqc_trust_bundle_signing_keys_configured
            .store(v, Ordering::Relaxed);
    }

    // ------------------------------------------------------------------
    // Run 055 — anti-rollback persistence accessors.
    // ------------------------------------------------------------------

    pub fn pqc_trust_bundle_sequence_highest(&self) -> u64 {
        self.pqc_trust_bundle_sequence_highest
            .load(Ordering::Relaxed)
    }
    /// Setter for the persisted highest sequence gauge. Called after
    /// a successful `check_and_update_sequence`. Reflects the value
    /// that is on disk, NOT the value the caller hopes to write.
    pub fn set_pqc_trust_bundle_sequence_highest(&self, v: u64) {
        self.pqc_trust_bundle_sequence_highest
            .store(v, Ordering::Relaxed);
    }
    pub fn pqc_trust_bundle_sequence_rollback_rejected_total(&self) -> u64 {
        self.pqc_trust_bundle_sequence_rollback_rejected_total
            .load(Ordering::Relaxed)
    }
    /// Increments the rollback-rejected counter by exactly one. Called
    /// only when an attempted bundle load is rejected because its
    /// sequence is strictly lower than the persisted highest.
    pub fn inc_pqc_trust_bundle_sequence_rollback_rejected(&self) {
        self.pqc_trust_bundle_sequence_rollback_rejected_total
            .fetch_add(1, Ordering::Relaxed);
    }
    pub fn pqc_trust_bundle_sequence_equal_fingerprint_mismatch_total(&self) -> u64 {
        self.pqc_trust_bundle_sequence_equal_fingerprint_mismatch_total
            .load(Ordering::Relaxed)
    }
    /// Increments the equal-sequence equivocation counter by exactly
    /// one. Called only when an attempted bundle load is rejected
    /// because its sequence equals the persisted highest but its
    /// canonical fingerprint differs from the persisted fingerprint.
    pub fn inc_pqc_trust_bundle_sequence_equal_fingerprint_mismatch(&self) {
        self.pqc_trust_bundle_sequence_equal_fingerprint_mismatch_total
            .fetch_add(1, Ordering::Relaxed);
    }
    pub fn pqc_trust_bundle_sequence_persist_failures_total(&self) -> u64 {
        self.pqc_trust_bundle_sequence_persist_failures_total
            .load(Ordering::Relaxed)
    }
    /// Increments the persist-failures counter by exactly one. Called
    /// only on a real I/O / serialise / rename failure when writing
    /// the sequence record.
    pub fn inc_pqc_trust_bundle_sequence_persist_failures(&self) {
        self.pqc_trust_bundle_sequence_persist_failures_total
            .fetch_add(1, Ordering::Relaxed);
    }

    // ----- Run 057: activation epoch/height gating gauges + counter ----
    pub fn pqc_trust_bundle_activation_height_required(&self) -> u64 {
        self.pqc_trust_bundle_activation_height_required
            .load(Ordering::Relaxed)
    }
    /// Setter for the bundle-level activation_height gauge. Reflects
    /// the highest `activation_height` declared across the most-
    /// recently loaded bundle and any of its Active roots. Stays at
    /// 0 when no `activation_height` was declared on the bundle.
    pub fn set_pqc_trust_bundle_activation_height_required(&self, v: u64) {
        self.pqc_trust_bundle_activation_height_required
            .store(v, Ordering::Relaxed);
    }
    pub fn pqc_trust_bundle_activation_height_current(&self) -> u64 {
        self.pqc_trust_bundle_activation_height_current
            .load(Ordering::Relaxed)
    }
    /// Setter for the runtime current_height gauge supplied to the
    /// activation gate. 0 means "no runtime height source was
    /// supplied", which is honest given Run 057's
    /// "current_height = 0 on a fresh-from-genesis node" surface.
    pub fn set_pqc_trust_bundle_activation_height_current(&self, v: u64) {
        self.pqc_trust_bundle_activation_height_current
            .store(v, Ordering::Relaxed);
    }
    pub fn pqc_trust_bundle_activation_epoch_required(&self) -> u64 {
        self.pqc_trust_bundle_activation_epoch_required
            .load(Ordering::Relaxed)
    }
    pub fn set_pqc_trust_bundle_activation_epoch_required(&self, v: u64) {
        self.pqc_trust_bundle_activation_epoch_required
            .store(v, Ordering::Relaxed);
    }
    pub fn pqc_trust_bundle_activation_epoch_current(&self) -> u64 {
        self.pqc_trust_bundle_activation_epoch_current
            .load(Ordering::Relaxed)
    }
    pub fn set_pqc_trust_bundle_activation_epoch_current(&self, v: u64) {
        self.pqc_trust_bundle_activation_epoch_current
            .store(v, Ordering::Relaxed);
    }
    pub fn pqc_trust_bundle_activation_rejected_total(&self) -> u64 {
        self.pqc_trust_bundle_activation_rejected_total
            .load(Ordering::Relaxed)
    }
    /// Increments the activation-rejected counter by exactly one.
    /// Called only when a bundle load is rejected because its
    /// activation gate is not yet satisfied or its runtime source is
    /// unavailable. Bumped exactly once per rejected load.
    pub fn inc_pqc_trust_bundle_activation_rejected(&self) {
        self.pqc_trust_bundle_activation_rejected_total
            .fetch_add(1, Ordering::Relaxed);
    }

    // ------------------------------------------------------------------
    // Run 072 — P2P session-eviction hook metric accessors.
    //
    // Bumped only by code paths that actually invoke the
    // `P2pSessionEvictor::evict_all_sessions` hook (Run 072 entry
    // point); Run 069 reload-check and Run 070 validate-only do NOT
    // bump these. See module comment on the struct fields for the full
    // discipline statement.
    // ------------------------------------------------------------------

    /// Total Run 072 eviction-hook invocations seen by this process,
    /// regardless of outcome.
    pub fn session_eviction_attempt_total(&self) -> u64 {
        self.session_eviction_attempt_total.load(Ordering::Relaxed)
    }

    /// Run 072 eviction-hook invocations that returned
    /// `Ok(EvictionReport)` with `report.is_full_success()`.
    pub fn session_eviction_success_total(&self) -> u64 {
        self.session_eviction_success_total.load(Ordering::Relaxed)
    }

    /// Run 072 eviction-hook invocations that returned `Err(_)` or
    /// `Ok(EvictionReport)` with `report.failed > 0`.
    pub fn session_eviction_failure_total(&self) -> u64 {
        self.session_eviction_failure_total.load(Ordering::Relaxed)
    }

    /// Total sessions reported `evicted` across all Run 072
    /// eviction-hook invocations. `report.failed` sessions are NOT
    /// counted here — only sessions the implementation believes
    /// it actually closed.
    pub fn session_eviction_sessions_evicted_total(&self) -> u64 {
        self.session_eviction_sessions_evicted_total
            .load(Ordering::Relaxed)
    }

    /// Record a Run 072 eviction-hook outcome on all four counters.
    /// Single source of truth so every call site emits a consistent
    /// row of counter updates. `failed > 0` or `Err(_)` upstream
    /// MUST land here with `success=false`.
    pub fn record_session_eviction(&self, evicted: u64, failed: u64, success: bool) {
        self.session_eviction_attempt_total
            .fetch_add(1, Ordering::Relaxed);
        if success {
            self.session_eviction_success_total
                .fetch_add(1, Ordering::Relaxed);
        } else {
            self.session_eviction_failure_total
                .fetch_add(1, Ordering::Relaxed);
        }
        if evicted > 0 {
            self.session_eviction_sessions_evicted_total
                .fetch_add(evicted, Ordering::Relaxed);
        }
        // `failed` is currently observable indirectly via
        // `failure_total - error_only_calls`; if a future run
        // demands a dedicated `failed_total` counter, add it
        // alongside (do not rename).
        let _ = failed;
    }

    // ------------------------------------------------------------------
    // Run 074 — long-running local operator-triggered live trust-bundle
    // reload-apply trigger metric accessors.
    // ------------------------------------------------------------------

    /// Run 074 — total triggers received by the long-running-node
    /// live-reload controller (every SIGHUP / programmatic entry,
    /// regardless of outcome).
    pub fn live_reload_trigger_total(&self) -> u64 {
        self.live_reload_trigger_total.load(Ordering::Relaxed)
    }

    /// Run 074 — successful Run 070 `apply_validated_candidate`
    /// calls on the long-running-node trigger path.
    pub fn live_reload_apply_success_total(&self) -> u64 {
        self.live_reload_apply_success_total.load(Ordering::Relaxed)
    }

    /// Run 074 — failed Run 070 `apply_validated_candidate` calls
    /// on the long-running-node trigger path (any
    /// `ReloadApplyError`, including fatal rollback-also-failed).
    pub fn live_reload_apply_failure_total(&self) -> u64 {
        self.live_reload_apply_failure_total.load(Ordering::Relaxed)
    }

    /// Run 074 — triggers rejected by the "in progress" guard
    /// because a previous trigger had not yet returned.
    pub fn live_reload_already_in_progress_total(&self) -> u64 {
        self.live_reload_already_in_progress_total
            .load(Ordering::Relaxed)
    }

    /// Run 074 — sum of `AppliedCandidate::session_evictions` across
    /// every successful long-running-node trigger.
    pub fn live_reload_sessions_evicted_total(&self) -> u64 {
        self.live_reload_sessions_evicted_total
            .load(Ordering::Relaxed)
    }

    /// Run 074 — last applied bundle sequence on the long-running
    /// node trigger path. Zero if no successful apply has occurred
    /// in this process lifetime.
    pub fn live_reload_last_applied_sequence(&self) -> u64 {
        self.live_reload_last_applied_sequence
            .load(Ordering::Relaxed)
    }

    /// Run 074 — record a trigger entry. Bumps
    /// `live_reload_trigger_total` unconditionally; this is the
    /// truthful "operator sent a trigger" counter, BEFORE the
    /// in-progress guard is consulted.
    pub fn record_live_reload_trigger(&self) {
        self.live_reload_trigger_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Run 074 — record that an in-progress guard rejected the
    /// current trigger.
    pub fn record_live_reload_already_in_progress(&self) {
        self.live_reload_already_in_progress_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Run 074 — record a successful apply: bump success counter,
    /// add `evicted` to the sessions-evicted counter, store
    /// `new_sequence` in the last-applied-sequence gauge.
    pub fn record_live_reload_apply_success(&self, evicted: u64, new_sequence: u64) {
        self.live_reload_apply_success_total
            .fetch_add(1, Ordering::Relaxed);
        if evicted > 0 {
            self.live_reload_sessions_evicted_total
                .fetch_add(evicted, Ordering::Relaxed);
        }
        self.live_reload_last_applied_sequence
            .store(new_sequence, Ordering::Relaxed);
    }

    /// Run 074 — record a failed apply (any `ReloadApplyError`
    /// surface, including fatal rollback-also-failed).
    pub fn record_live_reload_apply_failure(&self) {
        self.live_reload_apply_failure_total
            .fetch_add(1, Ordering::Relaxed);
    }

    // ------------------------------------------------------------------
    // Run 076 — disabled-by-default peer/gossiped trust-bundle
    // candidate validation boundary metric accessors and recorders.
    // ------------------------------------------------------------------

    /// Run 076 — total peer-supplied candidate envelopes observed by
    /// `pqc_trust_peer_candidate::PeerCandidateValidator::try_accept`
    /// (every entry, regardless of outcome). Bumped via
    /// [`record_peer_candidate_received`](Self::record_peer_candidate_received).
    pub fn peer_candidate_received_total(&self) -> u64 {
        self.peer_candidate_received_total.load(Ordering::Relaxed)
    }

    /// Run 076 — candidates that passed the reused Run 069 pipeline
    /// without being applied. **This is NOT an "applied" counter.**
    pub fn peer_candidate_validated_total(&self) -> u64 {
        self.peer_candidate_validated_total.load(Ordering::Relaxed)
    }

    /// Run 076 — candidates rejected at envelope-layer or by the
    /// reused Run 069 loader, or declared-metadata mismatch.
    pub fn peer_candidate_rejected_total(&self) -> u64 {
        self.peer_candidate_rejected_total.load(Ordering::Relaxed)
    }

    /// Run 076 — candidates dropped before any crypto because of
    /// `MAX_PEER_CANDIDATE_BUNDLE_BYTES`.
    pub fn peer_candidate_dropped_oversize_total(&self) -> u64 {
        self.peer_candidate_dropped_oversize_total
            .load(Ordering::Relaxed)
    }

    /// Run 076 — candidates blocked by the validator's fixed-window
    /// rate limiter before crypto.
    pub fn peer_candidate_rate_limited_total(&self) -> u64 {
        self.peer_candidate_rate_limited_total
            .load(Ordering::Relaxed)
    }

    /// Run 076 — candidates suppressed by the duplicate-fingerprint
    /// LRU before crypto.
    pub fn peer_candidate_duplicate_total(&self) -> u64 {
        self.peer_candidate_duplicate_total.load(Ordering::Relaxed)
    }

    /// Run 076 — candidates that hit the disabled-by-default
    /// short-circuit. Operators can confirm this counter stays at
    /// zero on a node that explicitly opted into the validator.
    pub fn peer_candidate_disabled_total(&self) -> u64 {
        self.peer_candidate_disabled_total.load(Ordering::Relaxed)
    }

    /// Run 076 — record entry to `try_accept` (every call). Bumped
    /// BEFORE the disabled / oversize / rate-limit / duplicate
    /// checks, mirroring the Run 074 `record_live_reload_trigger`
    /// discipline.
    pub fn record_peer_candidate_received(&self) {
        self.peer_candidate_received_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Run 076 — record `PeerCandidateOutcome::Validated`.
    pub fn record_peer_candidate_validated(&self) {
        self.peer_candidate_validated_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Run 076 — record `PeerCandidateOutcome::Rejected`.
    pub fn record_peer_candidate_rejected(&self) {
        self.peer_candidate_rejected_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Run 076 — record `PeerCandidateOutcome::Oversize`.
    pub fn record_peer_candidate_dropped_oversize(&self) {
        self.peer_candidate_dropped_oversize_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Run 076 — record `PeerCandidateOutcome::RateLimited`.
    pub fn record_peer_candidate_rate_limited(&self) {
        self.peer_candidate_rate_limited_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Run 076 — record `PeerCandidateOutcome::DuplicateSuppressed`.
    pub fn record_peer_candidate_duplicate(&self) {
        self.peer_candidate_duplicate_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Run 076 — record `PeerCandidateOutcome::Disabled`.
    pub fn record_peer_candidate_disabled(&self) {
        self.peer_candidate_disabled_total
            .fetch_add(1, Ordering::Relaxed);
    }

    // ------------------------------------------------------------------
    // Run 080 — disabled-by-default send-side / publisher counters.
    // See the field-level doc on the Run 080 block in the struct
    // definition for the discipline. These are bumped ONLY by
    // `LivePeerCandidateWirePublisher` in
    // `crate::pqc_peer_candidate_wire`.
    // ------------------------------------------------------------------

    /// Run 080 — current value of
    /// `qbind_p2p_pqc_trust_bundle_peer_candidate_sent_total`.
    pub fn peer_candidate_sent_total(&self) -> u64 {
        self.peer_candidate_sent_total.load(Ordering::Relaxed)
    }

    /// Run 080 — current value of
    /// `qbind_p2p_pqc_trust_bundle_peer_candidate_send_failure_total`.
    pub fn peer_candidate_send_failure_total(&self) -> u64 {
        self.peer_candidate_send_failure_total
            .load(Ordering::Relaxed)
    }

    /// Run 080 — current value of
    /// `qbind_p2p_pqc_trust_bundle_peer_candidate_send_no_peer_total`.
    pub fn peer_candidate_send_no_peer_total(&self) -> u64 {
        self.peer_candidate_send_no_peer_total
            .load(Ordering::Relaxed)
    }

    /// Run 080 — current value of
    /// `qbind_p2p_pqc_trust_bundle_peer_candidate_send_oversize_total`.
    pub fn peer_candidate_send_oversize_total(&self) -> u64 {
        self.peer_candidate_send_oversize_total
            .load(Ordering::Relaxed)
    }

    /// Run 080 — record a successful per-peer enqueue onto an
    /// authenticated peer's outbound raw-frame channel.
    pub fn record_peer_candidate_sent(&self) {
        self.peer_candidate_sent_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Run 080 — record a per-peer enqueue failure (queue full,
    /// peer disconnected, raw channel closed).
    pub fn record_peer_candidate_send_failure(&self) {
        self.peer_candidate_send_failure_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Run 080 — record a `publish_once` call that observed zero
    /// authenticated peers within the bounded wait timeout.
    pub fn record_peer_candidate_send_no_peer(&self) {
        self.peer_candidate_send_no_peer_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Run 080 — record a `publish_once` call that refused to
    /// send because the encoded frame exceeded
    /// `MAX_PEER_CANDIDATE_WIRE_FRAME_BYTES`.
    pub fn record_peer_candidate_send_oversize(&self) {
        self.peer_candidate_send_oversize_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn peer_candidate_propagation_attempt_total(&self) -> u64 {
        self.peer_candidate_propagation_attempt_total
            .load(Ordering::Relaxed)
    }

    pub fn peer_candidate_propagation_sent_total(&self) -> u64 {
        self.peer_candidate_propagation_sent_total
            .load(Ordering::Relaxed)
    }

    pub fn peer_candidate_propagation_suppressed_duplicate_total(&self) -> u64 {
        self.peer_candidate_propagation_suppressed_duplicate_total
            .load(Ordering::Relaxed)
    }

    pub fn peer_candidate_propagation_suppressed_invalid_total(&self) -> u64 {
        self.peer_candidate_propagation_suppressed_invalid_total
            .load(Ordering::Relaxed)
    }

    pub fn peer_candidate_propagation_rate_limited_total(&self) -> u64 {
        self.peer_candidate_propagation_rate_limited_total
            .load(Ordering::Relaxed)
    }

    pub fn record_peer_candidate_propagation_attempt(&self) {
        self.peer_candidate_propagation_attempt_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_peer_candidate_propagation_sent(&self) {
        self.peer_candidate_propagation_sent_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_peer_candidate_propagation_suppressed_duplicate(&self) {
        self.peer_candidate_propagation_suppressed_duplicate_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_peer_candidate_propagation_suppressed_invalid(&self) {
        self.peer_candidate_propagation_suppressed_invalid_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_peer_candidate_propagation_rate_limited(&self) {
        self.peer_candidate_propagation_rate_limited_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Total inbound connections refused by the runtime-owned connection-rate
    /// limiter (`qbind_p2p_connection_rate_drop_total`).
    pub fn connection_rate_drop_total(&self) -> u64 {
        self.connection_rate_drop_total.load(Ordering::Relaxed)
    }

    /// Record one inbound connection-rate refusal. Bumped only by the
    /// runtime-owned limiter on a `ConnectionRateLimited` decision.
    pub fn record_connection_rate_drop(&self) {
        self.connection_rate_drop_total
            .fetch_add(1, Ordering::Relaxed);
    }
}
// ============================================================================
// Run 044 — CertVerifyMetricsSink adapter
// ============================================================================
//
// `P2pMetrics` lives in `qbind-node`. `qbind-net::CertVerifyMetricsSink` is
// the smallest safe seam for the live KEMTLS handshake engine to call the
// existing per-reason `inc_pqc_cert_verify_*` setters on `P2pMetrics` from
// the cert-verification success/failure boundaries inside
// `qbind_net::handshake::parse_and_verify_client_cert` (listener) and
// `ClientHandshake::handle_server_accept` (dialer), without `qbind-net`
// depending on `qbind-node`.
//
// Behavioural contract (Run 044, observability-only):
// - Every counter that this adapter forwards already existed and was
//   already declared in `format_metrics` (Run 037 / Run 043). Only the
//   call-site mapping is new.
// - Each per-reason `inc_*` on `P2pMetrics` also bumps the aggregate
//   `pqc_cert_verify_rejected_total` counter exactly once via the
//   existing Run 037 contract (see e.g. `inc_pqc_cert_verify_rejected_bad_signature`
//   above).
// - No counter is bumped twice for the same cert verification event.
// - Verification behaviour is unaffected by whether the sink is installed.
impl qbind_net::CertVerifyMetricsSink for P2pMetrics {
    fn inc_accepted(&self) {
        self.inc_pqc_cert_verify_accepted();
    }
    fn inc_rejected_unknown_root(&self) {
        self.inc_pqc_cert_verify_rejected_unknown_root();
    }
    fn inc_rejected_wrong_suite(&self) {
        self.inc_pqc_cert_verify_rejected_wrong_suite();
    }
    fn inc_rejected_bad_signature(&self) {
        self.inc_pqc_cert_verify_rejected_bad_signature();
    }
    fn inc_rejected_validator_mismatch(&self) {
        self.inc_pqc_cert_verify_rejected_validator_mismatch();
    }
    fn inc_rejected_malformed(&self) {
        self.inc_pqc_cert_verify_rejected_malformed();
    }
    fn inc_rejected_expired(&self) {
        self.inc_pqc_cert_verify_rejected_expired();
    }
    fn inc_rejected_revoked(&self) {
        self.inc_pqc_cert_verify_rejected_revoked();
    }
}

// ============================================================================
// MonetaryMetrics - Monetary engine telemetry metrics (T196)
// ============================================================================

/// Metrics for the monetary engine telemetry (shadow mode) (T196).
///
/// Exposes the monetary engine's computed values for observability without
/// affecting actual token balances or supply.
///
/// # Prometheus-style naming
///
/// - `qbind_monetary_phase` → `phase()` (0=Bootstrap, 1=Transition, 2=Mature)
/// - `qbind_monetary_r_target_annual_bps` → `r_target_annual_bps()`
/// - `qbind_monetary_r_inf_annual_bps` → `r_inf_annual_bps()`
/// - `qbind_monetary_fee_coverage_ratio` → `fee_coverage_ratio()`
/// - `qbind_monetary_phase_recommendation` → `phase_recommendation()` (0=Stay, 1=Advance, 2=HoldBack)
/// - `qbind_monetary_smoothed_annual_fee_revenue` → `smoothed_annual_fee_revenue()`
/// - `qbind_monetary_decisions_total` → `decisions_total()`
#[derive(Debug, Default)]
pub struct MonetaryMetrics {
    /// Current phase as an integer (0=Bootstrap, 1=Transition, 2=Mature)
    phase: AtomicU64,

    /// Target annual inflation rate in basis points (1 bps = 0.01%)
    r_target_annual_bps: AtomicU64,

    /// Recommended annual inflation rate in basis points
    r_inf_annual_bps: AtomicU64,

    /// Fee coverage ratio (scaled by 1e6 for precision)
    fee_coverage_ratio_scaled: AtomicU64,

    /// Phase recommendation (0=Stay, 1=Advance, 2=HoldBack)
    phase_recommendation: AtomicU64,

    /// Smoothed annual fee revenue (scaled by 1e6 for precision)
    smoothed_annual_fee_revenue_scaled: AtomicU64,

    /// Total monetary decisions computed
    decisions_total: AtomicU64,

    // ========================================================================
    // T197: Monetary Mode & Seigniorage Metrics
    // ========================================================================
    /// Current monetary mode (0=Off, 1=Shadow, 2=Active)
    mode: AtomicU64,

    /// Total issuance to validators (monotonically increasing counter)
    issuance_validators_total: AtomicU64,

    /// Total issuance to treasury (monotonically increasing counter)
    issuance_treasury_total: AtomicU64,

    /// Total issuance to insurance (monotonically increasing counter)
    issuance_insurance_total: AtomicU64,

    /// Total issuance to community (monotonically increasing counter)
    issuance_community_total: AtomicU64,

    /// Total decisions applied in shadow mode
    decisions_applied_shadow_total: AtomicU64,

    /// Total decisions applied in active mode
    decisions_applied_active_total: AtomicU64,

    // ========================================================================
    // T199: Monetary Epoch State Metrics
    // ========================================================================
    /// Last epoch index where monetary state was updated
    last_epoch_index: AtomicU64,

    /// Total epoch-level monetary decisions computed (T199)
    /// Increments once per epoch when MonetaryMode != Off
    epoch_decisions_total: AtomicU64,

    // ========================================================================
    // T204: Phase Transition Metrics
    // ========================================================================
    /// Stake ratio in basis points (0–10,000)
    stake_ratio_bps: AtomicU64,

    /// Total phase transitions from Bootstrap to Transition
    phase_transitions_bootstrap_to_transition: AtomicU64,

    /// Total phase transitions from Transition to Mature
    phase_transitions_transition_to_mature: AtomicU64,

    /// Fee coverage ratio in basis points (T204)
    fee_coverage_ratio_bps: AtomicU64,
}

impl MonetaryMetrics {
    /// Create a new MonetaryMetrics instance.
    pub fn new() -> Self {
        Self::default()
    }

    /// Get current monetary phase as integer.
    pub fn phase(&self) -> u64 {
        self.phase.load(Ordering::Relaxed)
    }

    /// Set current monetary phase.
    pub fn set_phase(&self, phase: u64) {
        self.phase.store(phase, Ordering::Relaxed);
    }

    /// Get target annual inflation rate in basis points.
    pub fn r_target_annual_bps(&self) -> u64 {
        self.r_target_annual_bps.load(Ordering::Relaxed)
    }

    /// Set target annual inflation rate in basis points.
    pub fn set_r_target_annual_bps(&self, bps: u64) {
        self.r_target_annual_bps.store(bps, Ordering::Relaxed);
    }

    /// Get recommended annual inflation rate in basis points.
    pub fn r_inf_annual_bps(&self) -> u64 {
        self.r_inf_annual_bps.load(Ordering::Relaxed)
    }

    /// Set recommended annual inflation rate in basis points.
    pub fn set_r_inf_annual_bps(&self, bps: u64) {
        self.r_inf_annual_bps.store(bps, Ordering::Relaxed);
    }

    /// Get fee coverage ratio (returns scaled value, divide by 1e6 for actual).
    pub fn fee_coverage_ratio_scaled(&self) -> u64 {
        self.fee_coverage_ratio_scaled.load(Ordering::Relaxed)
    }

    /// Set fee coverage ratio (provide actual ratio, will be scaled by 1e6).
    pub fn set_fee_coverage_ratio(&self, ratio: f64) {
        let scaled = (ratio * 1_000_000.0).clamp(0.0, u64::MAX as f64) as u64;
        self.fee_coverage_ratio_scaled
            .store(scaled, Ordering::Relaxed);
    }

    /// Get phase recommendation as integer (0=Stay, 1=Advance, 2=HoldBack).
    pub fn phase_recommendation(&self) -> u64 {
        self.phase_recommendation.load(Ordering::Relaxed)
    }

    /// Set phase recommendation.
    pub fn set_phase_recommendation(&self, recommendation: u64) {
        self.phase_recommendation
            .store(recommendation, Ordering::Relaxed);
    }

    /// Get smoothed annual fee revenue (returns scaled value, divide by 1e6 for actual).
    pub fn smoothed_annual_fee_revenue_scaled(&self) -> u64 {
        self.smoothed_annual_fee_revenue_scaled
            .load(Ordering::Relaxed)
    }

    /// Set smoothed annual fee revenue (provide actual value, will be scaled by 1e6).
    pub fn set_smoothed_annual_fee_revenue(&self, revenue: f64) {
        let scaled = (revenue * 1_000_000.0).clamp(0.0, u64::MAX as f64) as u64;
        self.smoothed_annual_fee_revenue_scaled
            .store(scaled, Ordering::Relaxed);
    }

    /// Get total number of monetary decisions computed.
    pub fn decisions_total(&self) -> u64 {
        self.decisions_total.load(Ordering::Relaxed)
    }

    /// Increment decisions counter.
    pub fn inc_decisions(&self) {
        self.decisions_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Record a monetary decision and update all relevant gauges.
    ///
    /// This is a convenience method that updates all gauges from a `MonetaryDecision`
    /// and the associated state.
    ///
    /// # Arguments
    ///
    /// * `decision` - The computed monetary decision
    /// * `phase` - The current monetary phase (0=Bootstrap, 1=Transition, 2=Mature)
    /// * `fee_coverage_ratio` - The fee coverage ratio used in the computation
    /// * `smoothed_annual_fee_revenue` - The smoothed annual fee revenue
    pub fn record_decision(
        &self,
        effective_r_target_annual: f64,
        recommended_r_inf_annual: f64,
        phase: u64,
        phase_recommendation: u64,
        fee_coverage_ratio: f64,
        smoothed_annual_fee_revenue: f64,
    ) {
        // Convert rates to basis points (1 bps = 0.01% = 0.0001)
        let r_target_bps =
            (effective_r_target_annual * 10_000.0).clamp(0.0, u64::MAX as f64) as u64;
        let r_inf_bps = (recommended_r_inf_annual * 10_000.0).clamp(0.0, u64::MAX as f64) as u64;

        self.set_phase(phase);
        self.set_r_target_annual_bps(r_target_bps);
        self.set_r_inf_annual_bps(r_inf_bps);
        self.set_fee_coverage_ratio(fee_coverage_ratio);
        self.set_phase_recommendation(phase_recommendation);
        self.set_smoothed_annual_fee_revenue(smoothed_annual_fee_revenue);
        self.inc_decisions();
    }

    // ========================================================================
    // T197: Monetary Mode & Seigniorage Metrics
    // ========================================================================

    /// Get current monetary mode as integer (0=Off, 1=Shadow, 2=Active).
    pub fn mode(&self) -> u64 {
        self.mode.load(Ordering::Relaxed)
    }

    /// Set current monetary mode.
    pub fn set_mode(&self, mode: u64) {
        self.mode.store(mode, Ordering::Relaxed);
    }

    /// Get total issuance to validators.
    pub fn issuance_validators_total(&self) -> u64 {
        self.issuance_validators_total.load(Ordering::Relaxed)
    }

    /// Add issuance to validators counter.
    pub fn add_issuance_validators(&self, amount: u64) {
        self.issuance_validators_total
            .fetch_add(amount, Ordering::Relaxed);
    }

    /// Get total issuance to treasury.
    pub fn issuance_treasury_total(&self) -> u64 {
        self.issuance_treasury_total.load(Ordering::Relaxed)
    }

    /// Add issuance to treasury counter.
    pub fn add_issuance_treasury(&self, amount: u64) {
        self.issuance_treasury_total
            .fetch_add(amount, Ordering::Relaxed);
    }

    /// Get total issuance to insurance.
    pub fn issuance_insurance_total(&self) -> u64 {
        self.issuance_insurance_total.load(Ordering::Relaxed)
    }

    /// Add issuance to insurance counter.
    pub fn add_issuance_insurance(&self, amount: u64) {
        self.issuance_insurance_total
            .fetch_add(amount, Ordering::Relaxed);
    }

    /// Get total issuance to community.
    pub fn issuance_community_total(&self) -> u64 {
        self.issuance_community_total.load(Ordering::Relaxed)
    }

    /// Add issuance to community counter.
    pub fn add_issuance_community(&self, amount: u64) {
        self.issuance_community_total
            .fetch_add(amount, Ordering::Relaxed);
    }

    /// Get total decisions applied in shadow mode.
    pub fn decisions_applied_shadow_total(&self) -> u64 {
        self.decisions_applied_shadow_total.load(Ordering::Relaxed)
    }

    /// Increment shadow mode decisions counter.
    pub fn inc_decisions_applied_shadow(&self) {
        self.decisions_applied_shadow_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Get total decisions applied in active mode.
    pub fn decisions_applied_active_total(&self) -> u64 {
        self.decisions_applied_active_total.load(Ordering::Relaxed)
    }

    /// Increment active mode decisions counter.
    pub fn inc_decisions_applied_active(&self) {
        self.decisions_applied_active_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Record seigniorage issuance (T197).
    ///
    /// Call this after computing seigniorage split to update issuance counters.
    /// Amounts are in the smallest token unit (e.g., wei).
    ///
    /// # Arguments
    ///
    /// * `to_validators` - Amount issued to validator pool
    /// * `to_treasury` - Amount issued to treasury
    /// * `to_insurance` - Amount issued to insurance fund
    /// * `to_community` - Amount issued to community programs
    pub fn record_seigniorage_issuance(
        &self,
        to_validators: u64,
        to_treasury: u64,
        to_insurance: u64,
        to_community: u64,
    ) {
        self.add_issuance_validators(to_validators);
        self.add_issuance_treasury(to_treasury);
        self.add_issuance_insurance(to_insurance);
        self.add_issuance_community(to_community);
    }

    // ========================================================================
    // T199: Monetary Epoch State Metrics
    // ========================================================================

    /// Get last epoch index where monetary state was updated.
    pub fn last_epoch_index(&self) -> u64 {
        self.last_epoch_index.load(Ordering::Relaxed)
    }

    /// Set last epoch index.
    pub fn set_last_epoch_index(&self, epoch: u64) {
        self.last_epoch_index.store(epoch, Ordering::Relaxed);
    }

    /// Get total epoch-level monetary decisions computed (T199).
    pub fn epoch_decisions_total(&self) -> u64 {
        self.epoch_decisions_total.load(Ordering::Relaxed)
    }

    /// Increment epoch-level decisions counter (T199).
    pub fn inc_epoch_decisions(&self) {
        self.epoch_decisions_total.fetch_add(1, Ordering::Relaxed);
    }

    // ========================================================================
    // T204: Phase Transition Metrics
    // ========================================================================

    /// Get stake ratio in basis points.
    pub fn stake_ratio_bps(&self) -> u64 {
        self.stake_ratio_bps.load(Ordering::Relaxed)
    }

    /// Set stake ratio in basis points.
    pub fn set_stake_ratio_bps(&self, bps: u64) {
        self.stake_ratio_bps.store(bps, Ordering::Relaxed);
    }

    /// Get fee coverage ratio in basis points (T204).
    pub fn fee_coverage_ratio_bps(&self) -> u64 {
        self.fee_coverage_ratio_bps.load(Ordering::Relaxed)
    }

    /// Set fee coverage ratio in basis points (T204).
    pub fn set_fee_coverage_ratio_bps(&self, bps: u64) {
        self.fee_coverage_ratio_bps.store(bps, Ordering::Relaxed);
    }

    /// Get total Bootstrap → Transition phase transitions.
    pub fn phase_transitions_bootstrap_to_transition(&self) -> u64 {
        self.phase_transitions_bootstrap_to_transition
            .load(Ordering::Relaxed)
    }

    /// Increment Bootstrap → Transition phase transition counter.
    pub fn inc_phase_transitions_bootstrap_to_transition(&self) {
        self.phase_transitions_bootstrap_to_transition
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Get total Transition → Mature phase transitions.
    pub fn phase_transitions_transition_to_mature(&self) -> u64 {
        self.phase_transitions_transition_to_mature
            .load(Ordering::Relaxed)
    }

    /// Increment Transition → Mature phase transition counter.
    pub fn inc_phase_transitions_transition_to_mature(&self) {
        self.phase_transitions_transition_to_mature
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Record a phase transition (T204).
    ///
    /// Call this when a phase transition is applied. Updates the transition counters.
    ///
    /// # Arguments
    ///
    /// * `from_phase` - The phase before transition (0=Bootstrap, 1=Transition, 2=Mature)
    /// * `to_phase` - The phase after transition
    pub fn record_phase_transition(&self, from_phase: u64, to_phase: u64) {
        match (from_phase, to_phase) {
            (0, 1) => self.inc_phase_transitions_bootstrap_to_transition(),
            (1, 2) => self.inc_phase_transitions_transition_to_mature(),
            _ => {} // Invalid or no-op transition
        }
    }

    /// Record an epoch-level monetary decision (T199, T204 updated).
    ///
    /// Call this when updating MonetaryEpochState at an epoch boundary.
    /// Updates the last epoch index, relevant gauges, and increments the
    /// appropriate mode-specific counter (shadow or active).
    ///
    /// # Arguments
    ///
    /// * `epoch_index` - The epoch index being updated
    /// * `r_target_bps` - Target annual inflation rate in basis points
    /// * `r_inf_bps` - Recommended annual inflation rate in basis points
    /// * `phase` - Current monetary phase (0=Bootstrap, 1=Transition, 2=Mature)
    /// * `fee_coverage_ratio` - Fee coverage ratio (f64)
    /// * `mode` - Current monetary mode (1=Shadow, 2=Active)
    /// * `stake_ratio_bps` - Stake ratio in basis points (T204)
    /// * `fee_coverage_ratio_bps` - Fee coverage ratio in basis points (T204)
    /// * `phase_prev` - Previous phase (T204, for transition tracking)
    /// * `phase_transition_applied` - Whether a phase transition occurred (T204)
    #[allow(clippy::too_many_arguments)]
    pub fn record_epoch_decision_t204(
        &self,
        epoch_index: u64,
        r_target_bps: u64,
        r_inf_bps: u64,
        phase: u64,
        fee_coverage_ratio: f64,
        mode: u64,
        stake_ratio_bps_val: u64,
        fee_coverage_ratio_bps_val: u64,
        phase_prev: u64,
        phase_transition_applied: bool,
    ) {
        self.set_last_epoch_index(epoch_index);
        self.set_r_target_annual_bps(r_target_bps);
        self.set_r_inf_annual_bps(r_inf_bps);
        self.set_phase(phase);
        self.set_fee_coverage_ratio(fee_coverage_ratio);
        self.set_stake_ratio_bps(stake_ratio_bps_val);
        self.set_fee_coverage_ratio_bps(fee_coverage_ratio_bps_val);
        self.inc_epoch_decisions();

        // Increment mode-specific counter
        match mode {
            1 => self.inc_decisions_applied_shadow(),
            2 => self.inc_decisions_applied_active(),
            _ => {} // Off mode (0) doesn't record
        }

        // Record phase transition if one occurred (T204)
        if phase_transition_applied {
            self.record_phase_transition(phase_prev, phase);
        }
    }

    /// Record an epoch-level monetary decision (T199).
    ///
    /// Call this when updating MonetaryEpochState at an epoch boundary.
    /// Updates the last epoch index, relevant gauges, and increments the
    /// appropriate mode-specific counter (shadow or active).
    ///
    /// # Arguments
    ///
    /// * `epoch_index` - The epoch index being updated
    /// * `r_target_bps` - Target annual inflation rate in basis points
    /// * `r_inf_bps` - Recommended annual inflation rate in basis points
    /// * `phase` - Current monetary phase (0=Bootstrap, 1=Transition, 2=Mature)
    /// * `fee_coverage_ratio` - Fee coverage ratio
    /// * `mode` - Current monetary mode (1=Shadow, 2=Active)
    pub fn record_epoch_decision(
        &self,
        epoch_index: u64,
        r_target_bps: u64,
        r_inf_bps: u64,
        phase: u64,
        fee_coverage_ratio: f64,
        mode: u64,
    ) {
        self.set_last_epoch_index(epoch_index);
        self.set_r_target_annual_bps(r_target_bps);
        self.set_r_inf_annual_bps(r_inf_bps);
        self.set_phase(phase);
        self.set_fee_coverage_ratio(fee_coverage_ratio);
        self.inc_epoch_decisions();

        // Increment mode-specific counter
        match mode {
            1 => self.inc_decisions_applied_shadow(),
            2 => self.inc_decisions_applied_active(),
            _ => {} // Off mode (0) doesn't record
        }
    }

    /// Format metrics as Prometheus exposition format.
    pub fn format_metrics(&self) -> String {
        let mut output = String::new();
        output.push_str("\n# T196: Monetary engine telemetry metrics (shadow mode)\n");

        output.push_str(&format!("qbind_monetary_phase {}\n", self.phase()));
        output.push_str(&format!(
            "qbind_monetary_r_target_annual_bps {}\n",
            self.r_target_annual_bps()
        ));
        output.push_str(&format!(
            "qbind_monetary_r_inf_annual_bps {}\n",
            self.r_inf_annual_bps()
        ));
        output.push_str(&format!(
            "qbind_monetary_fee_coverage_ratio_scaled {}\n",
            self.fee_coverage_ratio_scaled()
        ));
        output.push_str(&format!(
            "qbind_monetary_phase_recommendation {}\n",
            self.phase_recommendation()
        ));
        output.push_str(&format!(
            "qbind_monetary_smoothed_annual_fee_revenue_scaled {}\n",
            self.smoothed_annual_fee_revenue_scaled()
        ));
        output.push_str(&format!(
            "qbind_monetary_decisions_total {}\n",
            self.decisions_total()
        ));

        // T197: Monetary mode and seigniorage metrics
        output.push_str("\n# T197: Monetary mode and seigniorage metrics\n");
        output.push_str(&format!("qbind_monetary_mode {}\n", self.mode()));
        output.push_str(&format!(
            "qbind_monetary_issuance_total{{bucket=\"validators\"}} {}\n",
            self.issuance_validators_total()
        ));
        output.push_str(&format!(
            "qbind_monetary_issuance_total{{bucket=\"treasury\"}} {}\n",
            self.issuance_treasury_total()
        ));
        output.push_str(&format!(
            "qbind_monetary_issuance_total{{bucket=\"insurance\"}} {}\n",
            self.issuance_insurance_total()
        ));
        output.push_str(&format!(
            "qbind_monetary_issuance_total{{bucket=\"community\"}} {}\n",
            self.issuance_community_total()
        ));
        output.push_str(&format!(
            "qbind_monetary_decisions_applied_total{{mode=\"shadow\"}} {}\n",
            self.decisions_applied_shadow_total()
        ));
        output.push_str(&format!(
            "qbind_monetary_decisions_applied_total{{mode=\"active\"}} {}\n",
            self.decisions_applied_active_total()
        ));

        // T199: Epoch-level monetary state metrics
        output.push_str("\n# T199: Epoch-level monetary state metrics\n");
        output.push_str(&format!(
            "qbind_monetary_epoch_last_index {}\n",
            self.last_epoch_index()
        ));
        output.push_str(&format!(
            "qbind_monetary_epoch_decisions_total {}\n",
            self.epoch_decisions_total()
        ));

        // T204: Phase transition metrics
        output.push_str("\n# T204: Phase transition metrics\n");
        output.push_str(&format!(
            "qbind_monetary_stake_ratio_bps {}\n",
            self.stake_ratio_bps()
        ));
        output.push_str(&format!(
            "qbind_monetary_fee_coverage_ratio_bps {}\n",
            self.fee_coverage_ratio_bps()
        ));
        output.push_str(&format!(
            "qbind_monetary_phase_transitions_total{{from=\"Bootstrap\",to=\"Transition\"}} {}\n",
            self.phase_transitions_bootstrap_to_transition()
        ));
        output.push_str(&format!(
            "qbind_monetary_phase_transitions_total{{from=\"Transition\",to=\"Mature\"}} {}\n",
            self.phase_transitions_transition_to_mature()
        ));

        output
    }
}

// ============================================================================
// T215: SnapshotMetrics - State snapshot metrics
// ============================================================================

/// Metrics for state snapshot operations (T215).
///
/// Tracks snapshot creation success/failure, timing, and current state.
/// Used for monitoring snapshot service health and performance.
///
/// # Prometheus-style naming
///
/// - `qbind_snapshot_last_height` → `last_height()` (gauge, last successful snapshot height)
/// - `qbind_snapshot_last_duration_ms` → `last_duration_ms()` (gauge, last snapshot duration)
/// - `qbind_snapshot_last_size_bytes` → `last_size_bytes()` (gauge, last snapshot size)
/// - `qbind_snapshot_success_total` → `success_total()` (counter, total successful snapshots)
/// - `qbind_snapshot_failure_total` → `failure_total()` (counter, total failed snapshots)
/// - `qbind_snapshot_in_progress` → `in_progress()` (gauge, 1 if snapshot is currently being created)
#[derive(Debug, Default)]
pub struct SnapshotMetrics {
    /// Height of the last successfully created snapshot.
    last_height: AtomicU64,

    /// Duration of the last snapshot operation in milliseconds.
    last_duration_ms: AtomicU64,

    /// Size of the last snapshot in bytes.
    last_size_bytes: AtomicU64,

    /// Unix timestamp (ms) of when the last snapshot was created.
    last_created_at_ms: AtomicU64,

    /// Total number of successful snapshot operations.
    success_total: AtomicU64,

    /// Total number of failed snapshot operations.
    failure_total: AtomicU64,

    /// Whether a snapshot operation is currently in progress (1 = yes, 0 = no).
    in_progress: AtomicU64,
}

impl SnapshotMetrics {
    /// Create a new SnapshotMetrics instance with all counters at zero.
    pub fn new() -> Self {
        Self::default()
    }

    /// Get the height of the last successful snapshot.
    pub fn last_height(&self) -> u64 {
        self.last_height.load(Ordering::Relaxed)
    }

    /// Get the duration of the last snapshot operation in milliseconds.
    pub fn last_duration_ms(&self) -> u64 {
        self.last_duration_ms.load(Ordering::Relaxed)
    }

    /// Get the size of the last snapshot in bytes.
    pub fn last_size_bytes(&self) -> u64 {
        self.last_size_bytes.load(Ordering::Relaxed)
    }

    /// Get the Unix timestamp (ms) of when the last snapshot was created.
    pub fn last_created_at_ms(&self) -> u64 {
        self.last_created_at_ms.load(Ordering::Relaxed)
    }

    /// Get the total number of successful snapshot operations.
    pub fn success_total(&self) -> u64 {
        self.success_total.load(Ordering::Relaxed)
    }

    /// Get the total number of failed snapshot operations.
    pub fn failure_total(&self) -> u64 {
        self.failure_total.load(Ordering::Relaxed)
    }

    /// Check if a snapshot operation is currently in progress.
    pub fn in_progress(&self) -> bool {
        self.in_progress.load(Ordering::Relaxed) != 0
    }

    /// Set the in_progress flag.
    pub fn set_in_progress(&self, in_progress: bool) {
        self.in_progress
            .store(if in_progress { 1 } else { 0 }, Ordering::Relaxed);
    }

    /// Record a successful snapshot operation.
    ///
    /// # Arguments
    ///
    /// * `height` - Block height of the snapshot
    /// * `duration_ms` - Duration of the snapshot operation in milliseconds
    /// * `size_bytes` - Size of the snapshot in bytes
    pub fn record_success(&self, height: u64, duration_ms: u64, size_bytes: u64) {
        self.last_height.store(height, Ordering::Relaxed);
        self.last_duration_ms.store(duration_ms, Ordering::Relaxed);
        self.last_size_bytes.store(size_bytes, Ordering::Relaxed);
        self.last_created_at_ms.store(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0),
            Ordering::Relaxed,
        );
        self.success_total.fetch_add(1, Ordering::Relaxed);
        self.set_in_progress(false);
    }

    /// Record a failed snapshot operation.
    pub fn record_failure(&self) {
        self.failure_total.fetch_add(1, Ordering::Relaxed);
        self.set_in_progress(false);
    }

    /// Format metrics as Prometheus exposition format.
    pub fn format_metrics(&self) -> String {
        let mut output = String::new();
        output.push_str("\n# T215: State snapshot metrics\n");

        output.push_str(&format!(
            "qbind_snapshot_last_height {}\n",
            self.last_height()
        ));
        output.push_str(&format!(
            "qbind_snapshot_last_duration_ms {}\n",
            self.last_duration_ms()
        ));
        output.push_str(&format!(
            "qbind_snapshot_last_size_bytes {}\n",
            self.last_size_bytes()
        ));
        output.push_str(&format!(
            "qbind_snapshot_last_created_at_ms {}\n",
            self.last_created_at_ms()
        ));
        output.push_str(&format!(
            "qbind_snapshot_success_total {}\n",
            self.success_total()
        ));
        output.push_str(&format!(
            "qbind_snapshot_failure_total {}\n",
            self.failure_total()
        ));
        output.push_str(&format!(
            "qbind_snapshot_in_progress {}\n",
            if self.in_progress() { 1 } else { 0 }
        ));

        output
    }
}

// ============================================================================
// SlashingMetrics - Slashing penalty metrics (T230)
// ============================================================================

/// Metrics for slashing/penalty enforcement (T230).
///
/// Tracks slashing evidence submissions, penalty applications, and jailing events.
/// Used by the runbook's slashing metrics table and dashboard alerts.
///
/// # Prometheus-style naming
///
/// - `qbind_slashing_evidence_total{offense="..."}` → Evidence submitted by type
/// - `qbind_slashing_penalty_total{offense="..."}` → Penalties applied by type
/// - `qbind_slashing_stake_burned_total` → Total stake burned (cumulative)
/// - `qbind_slashing_jail_events_total` → Total jailing events
/// - `qbind_slashing_mode_info{mode="..."}` → Current slashing mode
#[derive(Debug, Default)]
pub struct SlashingMetrics {
    // Evidence submission counters by offense type
    evidence_o1_double_sign: AtomicU64,
    evidence_o2_invalid_proposer_sig: AtomicU64,
    evidence_o3a_lazy_vote_single: AtomicU64,
    evidence_o3b_lazy_vote_repeated: AtomicU64,
    evidence_o4_invalid_dag_cert: AtomicU64,
    evidence_o5_dag_coupling_violation: AtomicU64,

    // Penalty application counters by offense type
    penalty_o1_double_sign: AtomicU64,
    penalty_o2_invalid_proposer_sig: AtomicU64,

    // Rejection counters
    evidence_rejected_invalid: AtomicU64,
    evidence_rejected_duplicate: AtomicU64,

    // Cumulative stake slashed (in native units)
    total_stake_burned: AtomicU64,

    // Total jailing events
    total_jail_events: AtomicU64,

    // Current slashing mode (0=Off, 1=RecordOnly, 2=EnforceCritical, 3=EnforceAll)
    current_mode: AtomicU64,
}

impl SlashingMetrics {
    /// Create a new SlashingMetrics instance with all counters at zero.
    pub fn new() -> Self {
        Self::default()
    }

    // ========================================================================
    // Evidence Counters
    // ========================================================================

    /// Increment O1 (double-signing) evidence counter.
    pub fn inc_evidence_o1(&self) {
        self.evidence_o1_double_sign.fetch_add(1, Ordering::Relaxed);
    }

    /// Increment O2 (invalid proposer sig) evidence counter.
    pub fn inc_evidence_o2(&self) {
        self.evidence_o2_invalid_proposer_sig
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Increment O3a (single lazy vote) evidence counter.
    pub fn inc_evidence_o3a(&self) {
        self.evidence_o3a_lazy_vote_single
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Increment O3b (repeated lazy votes) evidence counter.
    pub fn inc_evidence_o3b(&self) {
        self.evidence_o3b_lazy_vote_repeated
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Increment O4 (invalid DAG cert) evidence counter.
    pub fn inc_evidence_o4(&self) {
        self.evidence_o4_invalid_dag_cert
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Increment O5 (DAG coupling violation) evidence counter.
    pub fn inc_evidence_o5(&self) {
        self.evidence_o5_dag_coupling_violation
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Get total evidence submitted for all offense types.
    pub fn evidence_total(&self) -> u64 {
        self.evidence_o1_double_sign.load(Ordering::Relaxed)
            + self
                .evidence_o2_invalid_proposer_sig
                .load(Ordering::Relaxed)
            + self.evidence_o3a_lazy_vote_single.load(Ordering::Relaxed)
            + self.evidence_o3b_lazy_vote_repeated.load(Ordering::Relaxed)
            + self.evidence_o4_invalid_dag_cert.load(Ordering::Relaxed)
            + self
                .evidence_o5_dag_coupling_violation
                .load(Ordering::Relaxed)
    }

    /// Get O1 evidence count.
    pub fn evidence_o1_total(&self) -> u64 {
        self.evidence_o1_double_sign.load(Ordering::Relaxed)
    }

    /// Get O2 evidence count.
    pub fn evidence_o2_total(&self) -> u64 {
        self.evidence_o2_invalid_proposer_sig
            .load(Ordering::Relaxed)
    }

    // ========================================================================
    // Penalty Counters
    // ========================================================================

    /// Increment O1 penalty counter.
    pub fn inc_penalty_o1(&self) {
        self.penalty_o1_double_sign.fetch_add(1, Ordering::Relaxed);
    }

    /// Increment O2 penalty counter.
    pub fn inc_penalty_o2(&self) {
        self.penalty_o2_invalid_proposer_sig
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Get total penalties applied.
    pub fn penalty_total(&self) -> u64 {
        self.penalty_o1_double_sign.load(Ordering::Relaxed)
            + self.penalty_o2_invalid_proposer_sig.load(Ordering::Relaxed)
    }

    /// Get O1 penalty count.
    pub fn penalty_o1_total(&self) -> u64 {
        self.penalty_o1_double_sign.load(Ordering::Relaxed)
    }

    /// Get O2 penalty count.
    pub fn penalty_o2_total(&self) -> u64 {
        self.penalty_o2_invalid_proposer_sig.load(Ordering::Relaxed)
    }

    // ========================================================================
    // Rejection Counters
    // ========================================================================

    /// Increment invalid evidence rejection counter.
    pub fn inc_rejected_invalid(&self) {
        self.evidence_rejected_invalid
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Increment duplicate evidence rejection counter.
    pub fn inc_rejected_duplicate(&self) {
        self.evidence_rejected_duplicate
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Get total rejected invalid evidence.
    pub fn rejected_invalid_total(&self) -> u64 {
        self.evidence_rejected_invalid.load(Ordering::Relaxed)
    }

    /// Get total rejected duplicate evidence.
    pub fn rejected_duplicate_total(&self) -> u64 {
        self.evidence_rejected_duplicate.load(Ordering::Relaxed)
    }

    // ========================================================================
    // Stake and Jail Counters
    // ========================================================================

    /// Add to total stake burned.
    pub fn add_stake_burned(&self, amount: u64) {
        self.total_stake_burned.fetch_add(amount, Ordering::Relaxed);
    }

    /// Get total stake burned.
    pub fn total_stake_burned(&self) -> u64 {
        self.total_stake_burned.load(Ordering::Relaxed)
    }

    /// Increment jail events counter.
    pub fn inc_jail_event(&self) {
        self.total_jail_events.fetch_add(1, Ordering::Relaxed);
    }

    /// Get total jail events.
    pub fn total_jail_events(&self) -> u64 {
        self.total_jail_events.load(Ordering::Relaxed)
    }

    // ========================================================================
    // Mode Info
    // ========================================================================

    /// Set the current slashing mode.
    ///
    /// Mode values: 0=Off, 1=RecordOnly, 2=EnforceCritical, 3=EnforceAll
    pub fn set_mode(&self, mode: u64) {
        self.current_mode.store(mode, Ordering::Relaxed);
    }

    /// Get the current slashing mode value.
    pub fn current_mode(&self) -> u64 {
        self.current_mode.load(Ordering::Relaxed)
    }

    /// Get the current slashing mode as a string.
    pub fn current_mode_str(&self) -> &'static str {
        match self.current_mode() {
            0 => "off",
            1 => "record_only",
            2 => "enforce_critical",
            3 => "enforce_all",
            _ => "unknown",
        }
    }

    // ========================================================================
    // Prometheus Export
    // ========================================================================

    /// Format metrics as Prometheus exposition format.
    pub fn format_metrics(&self) -> String {
        let mut output = String::new();
        output.push_str("\n# T230: Slashing/penalty metrics\n");

        // Evidence counters
        output.push_str(&format!(
            "qbind_slashing_evidence_total{{offense=\"O1_double_sign\"}} {}\n",
            self.evidence_o1_double_sign.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_slashing_evidence_total{{offense=\"O2_invalid_proposer_sig\"}} {}\n",
            self.evidence_o2_invalid_proposer_sig
                .load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_slashing_evidence_total{{offense=\"O3a_lazy_vote_single\"}} {}\n",
            self.evidence_o3a_lazy_vote_single.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_slashing_evidence_total{{offense=\"O3b_lazy_vote_repeated\"}} {}\n",
            self.evidence_o3b_lazy_vote_repeated.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_slashing_evidence_total{{offense=\"O4_invalid_dag_cert\"}} {}\n",
            self.evidence_o4_invalid_dag_cert.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_slashing_evidence_total{{offense=\"O5_dag_coupling_violation\"}} {}\n",
            self.evidence_o5_dag_coupling_violation
                .load(Ordering::Relaxed)
        ));

        // Penalty counters
        output.push_str(&format!(
            "qbind_slashing_penalty_total{{offense=\"O1_double_sign\"}} {}\n",
            self.penalty_o1_double_sign.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_slashing_penalty_total{{offense=\"O2_invalid_proposer_sig\"}} {}\n",
            self.penalty_o2_invalid_proposer_sig.load(Ordering::Relaxed)
        ));

        // Rejection counters
        output.push_str(&format!(
            "qbind_slashing_rejected_total{{reason=\"invalid\"}} {}\n",
            self.evidence_rejected_invalid.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_slashing_rejected_total{{reason=\"duplicate\"}} {}\n",
            self.evidence_rejected_duplicate.load(Ordering::Relaxed)
        ));

        // Aggregate counters
        output.push_str(&format!(
            "qbind_slashing_stake_burned_total {}\n",
            self.total_stake_burned()
        ));
        output.push_str(&format!(
            "qbind_slashing_jail_events_total {}\n",
            self.total_jail_events()
        ));

        // Mode info
        output.push_str(&format!(
            "qbind_slashing_mode_info{{mode=\"{}\"}} 1\n",
            self.current_mode_str()
        ));

        output
    }
}

// ============================================================================
// DagCouplingMetrics - DAG coupling validation metrics (T191)
// ============================================================================

/// Metrics for DAG coupling validation on the validator side (T191, T192).
///
/// Tracks validation outcomes by mode and result type, as well as rejections
/// when in Enforce mode. Also tracks block-level invariant checks (T192).
///
/// # Prometheus-style naming
///
/// ## Proposal Validation (T191)
/// - `qbind_dag_coupling_validation_total{mode="...", result="..."}` → `validation_total(mode, result)`
/// - `qbind_dag_coupling_rejected_total{reason="..."}` → `rejected_total(reason)`
///
/// ## Block-Level Invariant Checks (T192)
/// - `qbind_dag_coupling_block_check_total{mode="...", result="..."}` → `block_check_total(result)`
/// - `qbind_dag_coupling_block_mismatch_total` → `block_mismatch_total()`
/// - `qbind_dag_coupling_block_missing_total` → `block_missing_total()`
#[derive(Debug, Default)]
pub struct DagCouplingMetrics {
    // Validation totals by result (all modes)
    validation_ok: AtomicU64,
    validation_not_required: AtomicU64,
    validation_uncoupled_missing: AtomicU64,
    validation_uncoupled_mismatch: AtomicU64,
    validation_unknown_batches: AtomicU64,
    validation_internal_error: AtomicU64,

    // Rejection totals by reason (Enforce mode only)
    rejected_uncoupled_missing: AtomicU64,
    rejected_uncoupled_mismatch: AtomicU64,
    rejected_unknown_batches: AtomicU64,
    rejected_internal_error: AtomicU64,

    // T192: Block-level invariant check totals
    block_check_not_checked: AtomicU64,
    block_check_ok: AtomicU64,
    block_check_missing: AtomicU64,
    block_check_mismatch: AtomicU64,
    block_check_internal_error: AtomicU64,
}

impl DagCouplingMetrics {
    /// Create a new DagCouplingMetrics instance.
    pub fn new() -> Self {
        Self::default()
    }

    /// Get validation count for a specific result.
    pub fn validation_total(&self, result: &str) -> u64 {
        match result {
            "ok" => self.validation_ok.load(Ordering::Relaxed),
            "not_required" => self.validation_not_required.load(Ordering::Relaxed),
            "uncoupled_missing" => self.validation_uncoupled_missing.load(Ordering::Relaxed),
            "uncoupled_mismatch" => self.validation_uncoupled_mismatch.load(Ordering::Relaxed),
            "unknown_batches" => self.validation_unknown_batches.load(Ordering::Relaxed),
            "internal_error" => self.validation_internal_error.load(Ordering::Relaxed),
            _ => 0,
        }
    }

    /// Get rejection count for a specific reason.
    pub fn rejected_total(&self, reason: &str) -> u64 {
        match reason {
            "uncoupled_missing" => self.rejected_uncoupled_missing.load(Ordering::Relaxed),
            "uncoupled_mismatch" => self.rejected_uncoupled_mismatch.load(Ordering::Relaxed),
            "unknown_batches" => self.rejected_unknown_batches.load(Ordering::Relaxed),
            "internal_error" => self.rejected_internal_error.load(Ordering::Relaxed),
            _ => 0,
        }
    }

    /// Get block-level invariant check count for a specific result (T192).
    pub fn block_check_total(&self, result: &str) -> u64 {
        match result {
            "not_checked" => self.block_check_not_checked.load(Ordering::Relaxed),
            "ok" => self.block_check_ok.load(Ordering::Relaxed),
            "missing" => self.block_check_missing.load(Ordering::Relaxed),
            "mismatch" => self.block_check_mismatch.load(Ordering::Relaxed),
            "internal_error" => self.block_check_internal_error.load(Ordering::Relaxed),
            _ => 0,
        }
    }

    /// Get total count of block-level mismatch violations (T192).
    pub fn block_mismatch_total(&self) -> u64 {
        self.block_check_mismatch.load(Ordering::Relaxed)
    }

    /// Get total count of block-level missing commitment violations (T192).
    pub fn block_missing_total(&self) -> u64 {
        self.block_check_missing.load(Ordering::Relaxed)
    }

    /// Record a validation result.
    pub fn record_validation(&self, result: &str) {
        match result {
            "ok" => {
                self.validation_ok.fetch_add(1, Ordering::Relaxed);
            }
            "not_required" => {
                self.validation_not_required.fetch_add(1, Ordering::Relaxed);
            }
            "uncoupled_missing" => {
                self.validation_uncoupled_missing
                    .fetch_add(1, Ordering::Relaxed);
            }
            "uncoupled_mismatch" => {
                self.validation_uncoupled_mismatch
                    .fetch_add(1, Ordering::Relaxed);
            }
            "unknown_batches" => {
                self.validation_unknown_batches
                    .fetch_add(1, Ordering::Relaxed);
            }
            "internal_error" => {
                self.validation_internal_error
                    .fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }
    }

    /// Record a rejection (Enforce mode only).
    pub fn record_rejection(&self, reason: &str) {
        match reason {
            "uncoupled_missing" => {
                self.rejected_uncoupled_missing
                    .fetch_add(1, Ordering::Relaxed);
            }
            "uncoupled_mismatch" => {
                self.rejected_uncoupled_mismatch
                    .fetch_add(1, Ordering::Relaxed);
            }
            "unknown_batches" => {
                self.rejected_unknown_batches
                    .fetch_add(1, Ordering::Relaxed);
            }
            "internal_error" => {
                self.rejected_internal_error.fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }
    }

    /// Record a block-level invariant check result (T192).
    pub fn record_block_check(&self, result: &str) {
        match result {
            "not_checked" => {
                self.block_check_not_checked.fetch_add(1, Ordering::Relaxed);
            }
            "ok" => {
                self.block_check_ok.fetch_add(1, Ordering::Relaxed);
            }
            "missing" => {
                self.block_check_missing.fetch_add(1, Ordering::Relaxed);
            }
            "mismatch" => {
                self.block_check_mismatch.fetch_add(1, Ordering::Relaxed);
            }
            "internal_error" => {
                self.block_check_internal_error
                    .fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }
    }

    /// Format metrics for Prometheus export.
    pub fn format_metrics(&self) -> String {
        let mut output = String::new();
        output.push_str("# DAG coupling validation metrics (T191)\n");

        // Validation totals
        output.push_str(&format!(
            "qbind_dag_coupling_validation_total{{result=\"ok\"}} {}\n",
            self.validation_ok.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_dag_coupling_validation_total{{result=\"not_required\"}} {}\n",
            self.validation_not_required.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_dag_coupling_validation_total{{result=\"uncoupled_missing\"}} {}\n",
            self.validation_uncoupled_missing.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_dag_coupling_validation_total{{result=\"uncoupled_mismatch\"}} {}\n",
            self.validation_uncoupled_mismatch.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_dag_coupling_validation_total{{result=\"unknown_batches\"}} {}\n",
            self.validation_unknown_batches.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_dag_coupling_validation_total{{result=\"internal_error\"}} {}\n",
            self.validation_internal_error.load(Ordering::Relaxed)
        ));

        // Rejection totals
        output.push_str(&format!(
            "qbind_dag_coupling_rejected_total{{reason=\"uncoupled_missing\"}} {}\n",
            self.rejected_uncoupled_missing.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_dag_coupling_rejected_total{{reason=\"uncoupled_mismatch\"}} {}\n",
            self.rejected_uncoupled_mismatch.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_dag_coupling_rejected_total{{reason=\"unknown_batches\"}} {}\n",
            self.rejected_unknown_batches.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_dag_coupling_rejected_total{{reason=\"internal_error\"}} {}\n",
            self.rejected_internal_error.load(Ordering::Relaxed)
        ));

        // T192: Block-level invariant check totals
        output.push_str("\n# T192: Block-level DAG coupling invariant check metrics\n");
        output.push_str(&format!(
            "qbind_dag_coupling_block_check_total{{result=\"not_checked\"}} {}\n",
            self.block_check_not_checked.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_dag_coupling_block_check_total{{result=\"ok\"}} {}\n",
            self.block_check_ok.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_dag_coupling_block_check_total{{result=\"missing\"}} {}\n",
            self.block_check_missing.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_dag_coupling_block_check_total{{result=\"mismatch\"}} {}\n",
            self.block_check_mismatch.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_dag_coupling_block_check_total{{result=\"internal_error\"}} {}\n",
            self.block_check_internal_error.load(Ordering::Relaxed)
        ));

        // T192: Convenience counters for violations
        output.push_str(&format!(
            "qbind_dag_coupling_block_mismatch_total {}\n",
            self.block_check_mismatch.load(Ordering::Relaxed)
        ));
        output.push_str(&format!(
            "qbind_dag_coupling_block_missing_total {}\n",
            self.block_check_missing.load(Ordering::Relaxed)
        ));

        output
    }
}

// ============================================================================
// T214: Signer Health Classification
// ============================================================================

/// Health classification for signer subsystems (T214).
///
/// This enum represents the aggregate health of HSM and remote signer backends
/// based on metrics counters. It is used for observability and health checks,
/// not for automatic failover decisions.
///
/// # Health States
///
/// - **Healthy**: No errors observed, all operations succeeding
/// - **Degraded**: Some errors but majority of operations succeeding (error rate < 50%)
/// - **Failed**: High error rate (>= 50%) or repeated failures
///
/// # Usage
///
/// ```rust,ignore
/// use qbind_node::metrics::{NodeMetrics, SignerHealth};
///
/// let metrics = NodeMetrics::new();
/// // ... operations occur ...
/// match metrics.signer_health() {
///     SignerHealth::Healthy => println!("Signer healthy"),
///     SignerHealth::Degraded => eprintln!("Signer degraded - check logs"),
///     SignerHealth::Failed => eprintln!("Signer failed - investigate immediately"),
/// }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignerHealth {
    /// Signer is healthy - no errors observed.
    Healthy,
    /// Signer is degraded - some errors but still signing (error rate < 50%).
    Degraded,
    /// Signer has failed - repeated failures or high error rate (>= 50%).
    Failed,
}

impl std::fmt::Display for SignerHealth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SignerHealth::Healthy => write!(f, "healthy"),
            SignerHealth::Degraded => write!(f, "degraded"),
            SignerHealth::Failed => write!(f, "failed"),
        }
    }
}

#[derive(Debug)]
pub struct NodeMetrics {
    network: NetworkMetrics,
    runtime: RuntimeMetrics,
    spawn_blocking: SpawnBlockingMetrics,
    /// Per-peer network metrics (T90.4).
    peer_network: PeerNetworkMetrics,
    /// Consensus round/view duration metrics (T90.5).
    consensus_round: ConsensusRoundMetrics,
    /// Connection limit rejection metrics (T105).
    connection_limit: ConnectionLimitMetrics,
    /// Storage operation latency metrics (T107).
    storage: StorageMetrics,
    /// Commit latency metrics (T107).
    commit: CommitMetrics,
    /// Suite transition metrics (T124).
    suite_transition: SuiteTransitionMetrics,
    /// Consensus progress metrics (T127).
    progress: ConsensusProgressMetrics,
    /// Binary restore-catchup counters.
    restore_catchup: RestoreCatchupMetrics,
    /// Binary B14 view-timeout/view-change counters.
    binary_view_timeout: BinaryViewTimeoutMetrics,
    /// Live committed consensus anchor.
    committed_anchor: ConsensusCommittedAnchorMetrics,
    /// Per-validator vote metrics (T128).
    validator_votes: ValidatorVoteMetrics,
    /// View lag gauge metrics (T128).
    view_lag: ViewLagMetrics,
    /// Per-validator equivocation metrics (T129).
    validator_equivocations: ValidatorEquivocationMetrics,
    /// KEM operation metrics (T137).
    kem_metrics: Arc<KemOpMetrics>,
    /// Configured channel capacities (for metrics export).
    channel_config: std::sync::RwLock<Option<ChannelCapacityConfig>>,
    /// Consensus T154 metrics (proposals, votes, timeouts, view).
    consensus_t154: ConsensusT154Metrics,
    /// Mempool metrics (T154).
    mempool: MempoolMetrics,
    /// Execution metrics (T154).
    execution: ExecutionMetrics,
    /// Signer/Keystore metrics (T154).
    signer_keystore: SignerKeystoreMetrics,
    /// Environment metrics (T162).
    environment: std::sync::RwLock<Option<EnvironmentMetrics>>,
    /// P2P transport metrics (T172).
    p2p: Arc<P2pMetrics>,
    /// DAG coupling validation metrics (T191).
    dag_coupling: DagCouplingMetrics,
    /// Monetary engine telemetry metrics (T196).
    monetary: MonetaryMetrics,
    /// HSM/PKCS#11 signer metrics (T211).
    hsm: crate::hsm_pkcs11::HsmMetrics,
    /// Remote signer client metrics (T212).
    remote_signer: crate::remote_signer::RemoteSignerMetrics,
    /// State snapshot metrics (T215).
    snapshot: SnapshotMetrics,
    /// Slashing/penalty metrics (T230).
    slashing: SlashingMetrics,
    /// MainNet profile invariants validation result (T237).
    /// 0 = not checked / failed, 1 = passed once.
    mainnet_invariants_ok: std::sync::atomic::AtomicU8,
    /// Run 031: timeout verification activation gauge.
    /// 0 = `BinaryConsensusLoopIo::verification_ctx` is `None`
    ///     (verification not active), 1 = active.
    timeout_verification_active: std::sync::atomic::AtomicU8,
    /// Run 032: timeout verification signer-loaded gauge.
    /// 0 = no `Arc<dyn ValidatorSigner>` was loaded by
    ///     `run_p2p_node` from `config.signer_keystore_path`,
    /// 1 = signer half of the bridge inputs is honestly populated.
    /// This is independent of `timeout_verification_active`: it
    /// will be 1 even when verification stays disabled because the
    /// peer key-provider half is still missing.
    timeout_verification_signer_loaded: std::sync::atomic::AtomicU8,
    /// Run 033: timeout verification key-provider-loaded gauge.
    /// 0 = no `SuiteAwareValidatorKeyProvider` was honestly built
    ///     from `network.static_peer_consensus_keys`,
    /// 1 = peer-side key-provider half of the bridge inputs is
    ///     honestly populated. Independent of
    ///     `timeout_verification_active`: it will be 1 even when
    ///     verification stays disabled because some other piece
    ///     (e.g. signer) is still missing.
    timeout_verification_key_provider_loaded: std::sync::atomic::AtomicU8,
    /// Run 033: number of validators in the active set used by the
    /// `TimeoutVerificationContext` (or 0 when verification is
    /// disabled). Surfaces honest scope of the configured validator
    /// set without exposing key material.
    timeout_verification_validator_count: std::sync::atomic::AtomicU64,
    /// Run 381: optional runtime build/chain context for the low-cardinality
    /// `qbind_node_build_info` info metric. `(env, chain_id)`; both render as
    /// `unknown` when unset. Never carries paths, hostnames, or endpoints.
    build_context: std::sync::RwLock<Option<BuildInfoContext>>,
    /// Run 381: optional qbind-owned data directory used only to compute the
    /// `qbind_node_data_dir_free_bytes` gauge. The path itself is NEVER
    /// emitted as a label — only the free-bytes value is exported.
    data_dir: std::sync::RwLock<Option<std::path::PathBuf>>,
    /// Run 418: authenticated peer→validator consensus binding-gate counters.
    /// Shared (`Arc`) with the installed
    /// [`crate::peer_consensus_binding::PeerConsensusBindingGate`] so the
    /// `/metrics` export reflects live gate decisions. Fixed low-cardinality
    /// `result="..."` labels only; never NodeIds, validator strings, IPs, or
    /// certificate bytes.
    consensus_binding: Arc<crate::peer_consensus_binding::ConsensusBindingMetrics>,
}

impl Default for NodeMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl NodeMetrics {
    /// Create a new metrics instance with all counters at zero.
    pub fn new() -> Self {
        NodeMetrics {
            network: NetworkMetrics::default(),
            runtime: RuntimeMetrics::default(),
            spawn_blocking: SpawnBlockingMetrics::default(),
            peer_network: PeerNetworkMetrics::new(),
            consensus_round: ConsensusRoundMetrics::new(),
            connection_limit: ConnectionLimitMetrics::new(),
            storage: StorageMetrics::new(),
            commit: CommitMetrics::new(),
            suite_transition: SuiteTransitionMetrics::new(),
            progress: ConsensusProgressMetrics::new(),
            restore_catchup: RestoreCatchupMetrics::new(),
            binary_view_timeout: BinaryViewTimeoutMetrics::new(),
            committed_anchor: ConsensusCommittedAnchorMetrics::new(),
            validator_votes: ValidatorVoteMetrics::new(),
            view_lag: ViewLagMetrics::new(),
            validator_equivocations: ValidatorEquivocationMetrics::new(),
            kem_metrics: Arc::new(KemOpMetrics::new()),
            channel_config: std::sync::RwLock::new(None),
            consensus_t154: ConsensusT154Metrics::new(),
            mempool: MempoolMetrics::new(),
            execution: ExecutionMetrics::new(),
            signer_keystore: SignerKeystoreMetrics::new(),
            environment: std::sync::RwLock::new(None),
            p2p: Arc::new(P2pMetrics::new()),
            dag_coupling: DagCouplingMetrics::new(),
            monetary: MonetaryMetrics::new(),
            hsm: crate::hsm_pkcs11::HsmMetrics::new(),
            remote_signer: crate::remote_signer::RemoteSignerMetrics::new(),
            snapshot: SnapshotMetrics::new(),
            slashing: SlashingMetrics::new(),
            mainnet_invariants_ok: std::sync::atomic::AtomicU8::new(0),
            timeout_verification_active: std::sync::atomic::AtomicU8::new(0),
            timeout_verification_signer_loaded: std::sync::atomic::AtomicU8::new(0),
            timeout_verification_key_provider_loaded: std::sync::atomic::AtomicU8::new(0),
            timeout_verification_validator_count: std::sync::atomic::AtomicU64::new(0),
            build_context: std::sync::RwLock::new(None),
            data_dir: std::sync::RwLock::new(None),
            consensus_binding: Arc::new(
                crate::peer_consensus_binding::ConsensusBindingMetrics::new(),
            ),
        }
    }

    /// Get network metrics.
    pub fn network(&self) -> &NetworkMetrics {
        &self.network
    }

    /// Run 418: get the shared authenticated peer→validator consensus
    /// binding-gate metrics handle, for installation into the gate.
    pub fn consensus_binding(
        &self,
    ) -> Arc<crate::peer_consensus_binding::ConsensusBindingMetrics> {
        Arc::clone(&self.consensus_binding)
    }

    /// Run 381: set the runtime build/chain context for `qbind_node_build_info`.
    ///
    /// `env` and `chain_id` are sanitized to a low-cardinality label vocabulary
    /// on emission. No path, hostname, or endpoint is ever accepted here.
    pub fn set_build_context(&self, env: &str, chain_id: &str) {
        if let Ok(mut guard) = self.build_context.write() {
            *guard = Some(BuildInfoContext {
                env: env.to_string(),
                chain_id: chain_id.to_string(),
            });
        }
    }

    /// Run 381: set the qbind-owned data directory used to compute
    /// `qbind_node_data_dir_free_bytes`. Only the free-bytes value derived from
    /// this path is ever exported; the path itself is never emitted.
    pub fn set_data_dir(&self, path: std::path::PathBuf) {
        if let Ok(mut guard) = self.data_dir.write() {
            *guard = Some(path);
        }
    }

    /// Get runtime metrics.
    pub fn runtime(&self) -> &RuntimeMetrics {
        &self.runtime
    }

    /// Get spawn_blocking metrics.
    pub fn spawn_blocking(&self) -> &SpawnBlockingMetrics {
        &self.spawn_blocking
    }

    /// Get per-peer network metrics (T90.4).
    pub fn peer_network(&self) -> &PeerNetworkMetrics {
        &self.peer_network
    }

    /// Get consensus round/view duration metrics (T90.5).
    pub fn consensus_round(&self) -> &ConsensusRoundMetrics {
        &self.consensus_round
    }

    /// Get connection limit rejection metrics (T105).
    pub fn connection_limit(&self) -> &ConnectionLimitMetrics {
        &self.connection_limit
    }

    /// Get storage operation latency metrics (T107).
    pub fn storage(&self) -> &StorageMetrics {
        &self.storage
    }

    /// Get commit latency metrics (T107).
    pub fn commit(&self) -> &CommitMetrics {
        &self.commit
    }

    /// Get suite transition metrics (T124).
    pub fn suite_transition(&self) -> &SuiteTransitionMetrics {
        &self.suite_transition
    }

    /// Get consensus progress metrics (T127).
    pub fn progress(&self) -> &ConsensusProgressMetrics {
        &self.progress
    }

    /// Get binary restore-catchup metrics.
    pub fn restore_catchup(&self) -> &RestoreCatchupMetrics {
        &self.restore_catchup
    }

    /// Get binary B14 view-timeout/view-change metrics.
    pub fn binary_view_timeout(&self) -> &BinaryViewTimeoutMetrics {
        &self.binary_view_timeout
    }

    /// Get live committed anchor metrics.
    pub fn committed_anchor(&self) -> &ConsensusCommittedAnchorMetrics {
        &self.committed_anchor
    }

    /// Get per-validator vote metrics (T128).
    pub fn validator_votes(&self) -> &ValidatorVoteMetrics {
        &self.validator_votes
    }

    /// Get view lag metrics (T128).
    pub fn view_lag(&self) -> &ViewLagMetrics {
        &self.view_lag
    }

    /// Get per-validator equivocation metrics (T129).
    pub fn validator_equivocations(&self) -> &ValidatorEquivocationMetrics {
        &self.validator_equivocations
    }

    /// Get KEM operation metrics (T137).
    pub fn kem_metrics(&self) -> Arc<KemOpMetrics> {
        Arc::clone(&self.kem_metrics)
    }

    /// Get consensus T154 metrics (proposals, votes, timeouts, view).
    pub fn consensus_t154(&self) -> &ConsensusT154Metrics {
        &self.consensus_t154
    }

    /// Get mempool metrics (T154).
    pub fn mempool(&self) -> &MempoolMetrics {
        &self.mempool
    }

    /// Get execution metrics (T154).
    pub fn execution(&self) -> &ExecutionMetrics {
        &self.execution
    }

    /// Get signer/keystore metrics (T154).
    pub fn signer_keystore(&self) -> &SignerKeystoreMetrics {
        &self.signer_keystore
    }

    /// Get P2P transport metrics (T172).
    pub fn p2p(&self) -> &P2pMetrics {
        &self.p2p
    }

    /// Get a shareable handle to the P2P transport metrics (T172).
    ///
    /// Run 043: the live P2P transport (`P2pNodeBuilder::build()`) needs to
    /// increment the same `P2pMetrics` instance that the live `/metrics`
    /// HTTP endpoint scrapes via `NodeMetrics::format_metrics`. Wire the
    /// node's `Arc<P2pMetrics>` into the builder with
    /// `P2pNodeBuilder::with_p2p_metrics(node_metrics.p2p_arc())` so the
    /// `qbind_p2p_pqc_*` family on `/metrics` reflects live cert-verify
    /// activity instead of a parallel, never-scraped counter.
    pub fn p2p_arc(&self) -> Arc<P2pMetrics> {
        Arc::clone(&self.p2p)
    }

    /// Get DAG coupling validation metrics (T191).
    pub fn dag_coupling(&self) -> &DagCouplingMetrics {
        &self.dag_coupling
    }

    /// Get monetary engine telemetry metrics (T196).
    pub fn monetary(&self) -> &MonetaryMetrics {
        &self.monetary
    }

    /// Get HSM/PKCS#11 signer metrics (T211).
    pub fn hsm(&self) -> &crate::hsm_pkcs11::HsmMetrics {
        &self.hsm
    }

    /// Get remote signer client metrics (T212).
    pub fn remote_signer(&self) -> &crate::remote_signer::RemoteSignerMetrics {
        &self.remote_signer
    }

    /// Get state snapshot metrics (T215).
    pub fn snapshot(&self) -> &SnapshotMetrics {
        &self.snapshot
    }

    /// Get slashing/penalty metrics (T230).
    pub fn slashing(&self) -> &SlashingMetrics {
        &self.slashing
    }

    /// Compute the overall signer health based on HSM and remote signer metrics (T214).
    ///
    /// This is a pure helper that derives a health classification from the underlying
    /// counters. The heuristic is:
    ///
    /// - **Healthy**: No errors in the last observation window
    /// - **Degraded**: Some errors but still signing (error rate < 50%)
    /// - **Failed**: Repeated failures (error rate >= 50% or all recent ops failed)
    ///
    /// # Returns
    ///
    /// A `SignerHealth` variant indicating the current health status.
    ///
    /// # Note
    ///
    /// This is a point-in-time snapshot. For production monitoring, use the
    /// underlying metrics counters with a time-series database.
    pub fn signer_health(&self) -> SignerHealth {
        // Get HSM metrics
        let hsm_success = self.hsm.sign_success_total();
        let hsm_errors = self.hsm.sign_error_config_total() + self.hsm.sign_error_runtime_total();

        // Get remote signer metrics
        let rs_requests = self.remote_signer.requests_proposal_total()
            + self.remote_signer.requests_vote_total()
            + self.remote_signer.requests_timeout_total();
        let rs_failures = self.remote_signer.failures_transport_total()
            + self.remote_signer.failures_timeout_total()
            + self.remote_signer.failures_server_reject_total()
            + self.remote_signer.failures_protocol_total();

        // Combine totals
        let total_success = hsm_success + rs_requests.saturating_sub(rs_failures);
        let total_errors = hsm_errors + rs_failures;
        let total_ops = total_success + total_errors;

        if total_ops == 0 {
            // No operations yet - consider healthy (startup state)
            return SignerHealth::Healthy;
        }

        // Calculate error rate
        let error_rate_percent = (total_errors * 100) / total_ops;

        if total_errors == 0 {
            SignerHealth::Healthy
        } else if error_rate_percent < 50 {
            SignerHealth::Degraded
        } else {
            SignerHealth::Failed
        }
    }

    /// Record a DAG coupling validation result (T191).
    ///
    /// This method records both the validation outcome and, if in Enforce mode,
    /// the rejection reason.
    ///
    /// # Arguments
    ///
    /// * `result` - The validation result from `validate_dag_coupling_for_proposal()`
    /// * `mode` - The current DAG coupling mode
    pub fn record_dag_coupling_validation(
        &self,
        result: &crate::hotstuff_node_sim::DagCouplingValidationResult,
        mode: &crate::node_config::DagCouplingMode,
    ) {
        use crate::hotstuff_node_sim::DagCouplingValidationResult;
        use crate::node_config::DagCouplingMode;

        // Record validation result
        let result_str = match result {
            DagCouplingValidationResult::Ok => "ok",
            DagCouplingValidationResult::NotRequired => "not_required",
            DagCouplingValidationResult::UncoupledMissing => "uncoupled_missing",
            DagCouplingValidationResult::UncoupledMismatch => "uncoupled_mismatch",
            DagCouplingValidationResult::UnknownBatches => "unknown_batches",
            DagCouplingValidationResult::InternalError(_) => "internal_error",
        };
        self.dag_coupling.record_validation(result_str);

        // In Enforce mode, also record rejection if validation failed
        if *mode == DagCouplingMode::Enforce {
            match result {
                DagCouplingValidationResult::UncoupledMissing => {
                    self.dag_coupling.record_rejection("uncoupled_missing");
                }
                DagCouplingValidationResult::UncoupledMismatch => {
                    self.dag_coupling.record_rejection("uncoupled_mismatch");
                }
                DagCouplingValidationResult::UnknownBatches => {
                    self.dag_coupling.record_rejection("unknown_batches");
                }
                DagCouplingValidationResult::InternalError(_) => {
                    self.dag_coupling.record_rejection("internal_error");
                }
                DagCouplingValidationResult::Ok | DagCouplingValidationResult::NotRequired => {
                    // No rejection
                }
            }
        }
    }

    /// Record a DAG coupling block-level invariant check result (T192).
    ///
    /// This method records the outcome of the post-commit block-level invariant
    /// check that verifies committed blocks have valid batch_commitment fields.
    ///
    /// # Arguments
    ///
    /// * `result` - The check result from `check_dag_coupling_invariant_for_committed_block()`
    /// * `mode` - The current DAG coupling mode
    pub fn record_dag_coupling_block_check(
        &self,
        result: &crate::hotstuff_node_sim::DagCouplingBlockCheckResult,
        #[allow(unused_variables)] mode: &crate::node_config::DagCouplingMode,
    ) {
        use crate::hotstuff_node_sim::DagCouplingBlockCheckResult;

        // Record block check result
        let result_str = match result {
            DagCouplingBlockCheckResult::NotChecked => "not_checked",
            DagCouplingBlockCheckResult::Ok => "ok",
            DagCouplingBlockCheckResult::MissingCommitment => "missing",
            DagCouplingBlockCheckResult::Mismatch => "mismatch",
            DagCouplingBlockCheckResult::InternalError(_) => "internal_error",
        };
        self.dag_coupling.record_block_check(result_str);
        // Note: `mode` is reserved for future use (e.g., mode-specific metrics labels)
    }

    /// Set the network environment for metrics export (T162).
    ///
    /// Call this during node initialization to record the selected
    /// environment in the metrics output.
    pub fn set_environment(&self, env: qbind_types::NetworkEnvironment) {
        if let Ok(mut guard) = self.environment.write() {
            *guard = Some(EnvironmentMetrics::new(env));
        }
    }

    /// Get the environment metrics (if set).
    pub fn environment(&self) -> Option<EnvironmentMetrics> {
        self.environment.read().ok().and_then(|g| g.clone())
    }

    /// Set the channel capacity configuration for metrics export.
    ///
    /// Call this during node initialization to record the effective
    /// channel capacities in the metrics output.
    pub fn set_channel_config(&self, config: ChannelCapacityConfig) {
        if let Ok(mut guard) = self.channel_config.write() {
            *guard = Some(config);
        }
    }

    /// Get the channel capacity configuration (if set).
    pub fn channel_config(&self) -> Option<ChannelCapacityConfig> {
        self.channel_config.read().ok().and_then(|g| g.clone())
    }

    /// Mark that MainNet profile invariants passed validation (T237).
    ///
    /// Call this after `validate_mainnet_invariants()` returns `Ok(())` to
    /// record that the node started with a valid MainNet configuration.
    /// This sets the gauge `qbind_mainnet_profile_invariants_ok` to 1.
    pub fn set_mainnet_invariants_ok(&self) {
        self.mainnet_invariants_ok
            .store(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// Get the MainNet profile invariants status (T237).
    ///
    /// Returns 1 if `validate_mainnet_invariants()` passed, 0 otherwise.
    pub fn mainnet_invariants_ok(&self) -> u8 {
        self.mainnet_invariants_ok
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Run 031: record whether timeout verification is active in the
    /// binary consensus loop.
    ///
    /// Sets the gauge `qbind_timeout_verification_active` to 1 when
    /// `BinaryConsensusLoopIo::verification_ctx` will be `Some(_)`,
    /// 0 otherwise. The setter is idempotent and does not store
    /// any key material.
    pub fn set_timeout_verification_active(&self, active: bool) {
        self.timeout_verification_active
            .store(active as u8, std::sync::atomic::Ordering::Relaxed);
    }

    /// Run 031: get the timeout verification activation gauge.
    pub fn timeout_verification_active(&self) -> u8 {
        self.timeout_verification_active
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Run 032: record whether the local validator signer was
    /// successfully loaded from `config.signer_keystore_path`.
    ///
    /// Sets the gauge `qbind_timeout_verification_signer_loaded`
    /// to 1 when an `Arc<dyn ValidatorSigner>` is now available
    /// to feed into `TimeoutVerificationBridgeInputs::signer`,
    /// 0 otherwise. The setter is idempotent and does not store
    /// any key material.
    pub fn set_timeout_verification_signer_loaded(&self, loaded: bool) {
        self.timeout_verification_signer_loaded
            .store(loaded as u8, std::sync::atomic::Ordering::Relaxed);
    }

    /// Run 032: get the timeout verification signer-loaded gauge.
    pub fn timeout_verification_signer_loaded(&self) -> u8 {
        self.timeout_verification_signer_loaded
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Run 033: record whether a `SuiteAwareValidatorKeyProvider`
    /// was honestly built from `network.static_peer_consensus_keys`.
    ///
    /// Sets `qbind_timeout_verification_key_provider_loaded` to 1
    /// when the peer-side key-provider half of the bridge inputs is
    /// honestly populated, 0 otherwise. The setter is idempotent
    /// and does not store any key material.
    pub fn set_timeout_verification_key_provider_loaded(&self, loaded: bool) {
        self.timeout_verification_key_provider_loaded
            .store(loaded as u8, std::sync::atomic::Ordering::Relaxed);
    }

    /// Run 033: get the timeout verification key-provider-loaded gauge.
    pub fn timeout_verification_key_provider_loaded(&self) -> u8 {
        self.timeout_verification_key_provider_loaded
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Run 033: record the active validator-set size used by the
    /// `TimeoutVerificationContext`. Set to 0 when verification is
    /// disabled.
    pub fn set_timeout_verification_validator_count(&self, count: u64) {
        self.timeout_verification_validator_count
            .store(count, std::sync::atomic::Ordering::Relaxed);
    }

    /// Run 033: get the active validator-set size gauge.
    pub fn timeout_verification_validator_count(&self) -> u64 {
        self.timeout_verification_validator_count
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Format metrics as a string for logging or HTTP endpoint.
    ///
    /// The output follows a Prometheus-compatible format where possible.
    pub fn format_metrics(&self) -> String {
        let mut output = String::new();

        // Network metrics
        output.push_str("# Network metrics\n");
        output.push_str(&format!(
            "consensus_net_inbound_total{{kind=\"vote\"}} {}\n",
            self.network.inbound_vote_total()
        ));
        output.push_str(&format!(
            "consensus_net_inbound_total{{kind=\"proposal\"}} {}\n",
            self.network.inbound_proposal_total()
        ));
        output.push_str(&format!(
            "consensus_net_inbound_total{{kind=\"other\"}} {}\n",
            self.network.inbound_other_total()
        ));
        output.push_str(&format!(
            "consensus_net_outbound_total{{kind=\"vote_send_to\"}} {}\n",
            self.network.outbound_vote_send_to_total()
        ));
        output.push_str(&format!(
            "consensus_net_outbound_total{{kind=\"vote_broadcast\"}} {}\n",
            self.network.outbound_vote_broadcast_total()
        ));
        output.push_str(&format!(
            "consensus_net_outbound_total{{kind=\"proposal_broadcast\"}} {}\n",
            self.network.outbound_proposal_broadcast_total()
        ));
        output.push_str(&format!(
            "consensus_net_outbound_dropped_total {}\n",
            self.network.outbound_dropped_total()
        ));
        output.push_str(&format!(
            "consensus_net_inbound_channel_closed_total {}\n",
            self.network.inbound_channel_closed_total()
        ));
        output.push_str(&format!(
            "consensus_net_outbound_queue_depth {}\n",
            self.network.outbound_queue_depth()
        ));

        // Runtime metrics
        output.push_str("\n# Runtime metrics\n");
        output.push_str(&format!(
            "consensus_events_total{{kind=\"tick\"}} {}\n",
            self.runtime.events_tick_total()
        ));
        output.push_str(&format!(
            "consensus_events_total{{kind=\"incoming_message\"}} {}\n",
            self.runtime.events_incoming_message_total()
        ));
        output.push_str(&format!(
            "consensus_events_total{{kind=\"shutdown\"}} {}\n",
            self.runtime.events_shutdown_total()
        ));
        output.push_str(&format!(
            "consensus_runtime_ticks_per_second {}\n",
            self.runtime.ticks_per_second()
        ));

        // spawn_blocking metrics
        // Histogram buckets are cumulative per Prometheus conventions:
        // - le="0.001": count of samples <= 1ms
        // - le="0.01": count of samples <= 10ms (includes all from le="0.001")
        // - le="0.1": count of samples <= 100ms (includes all from le="0.01")
        // - le="+Inf": count of all samples (total)
        output.push_str("\n# spawn_blocking metrics\n");
        output.push_str(&format!(
            "consensus_net_spawn_blocking_total {}\n",
            self.spawn_blocking.spawn_blocking_total()
        ));
        output.push_str(&format!(
            "consensus_net_spawn_blocking_duration_bucket{{le=\"0.001\"}} {}\n",
            self.spawn_blocking.latency_under_1ms()
        ));
        output.push_str(&format!(
            "consensus_net_spawn_blocking_duration_bucket{{le=\"0.01\"}} {}\n",
            self.spawn_blocking.latency_under_1ms() + self.spawn_blocking.latency_1ms_to_10ms()
        ));
        output.push_str(&format!(
            "consensus_net_spawn_blocking_duration_bucket{{le=\"0.1\"}} {}\n",
            self.spawn_blocking.latency_under_1ms()
                + self.spawn_blocking.latency_1ms_to_10ms()
                + self.spawn_blocking.latency_10ms_to_100ms()
        ));
        output.push_str(&format!(
            "consensus_net_spawn_blocking_duration_bucket{{le=\"+Inf\"}} {}\n",
            self.spawn_blocking.spawn_blocking_total()
        ));

        // Channel capacity configuration (T90.2)
        output.push_str("\n# Channel capacity configuration\n");
        if let Some(config) = self.channel_config() {
            output.push_str(&format!(
                "consensus_channel_config{{kind=\"event\"}} {}\n",
                config.consensus_event_capacity
            ));
            output.push_str(&format!(
                "consensus_channel_config{{kind=\"outbound_command\"}} {}\n",
                config.outbound_command_capacity
            ));
            output.push_str(&format!(
                "consensus_channel_config{{kind=\"async_peer_inbound\"}} {}\n",
                config.async_peer_inbound_capacity
            ));
            output.push_str(&format!(
                "consensus_channel_config{{kind=\"async_peer_outbound\"}} {}\n",
                config.async_peer_outbound_capacity
            ));
        } else {
            // Output default values if config not set
            output.push_str("consensus_channel_config{kind=\"event\"} 1024\n");
            output.push_str("consensus_channel_config{kind=\"outbound_command\"} 1024\n");
            output.push_str("consensus_channel_config{kind=\"async_peer_inbound\"} 1024\n");
            output.push_str("consensus_channel_config{kind=\"async_peer_outbound\"} 256\n");
        }

        // Priority-based metrics (T90.3)
        output.push_str("\n# Priority-based outbound metrics (T90.3)\n");
        output.push_str(&format!(
            "consensus_net_outbound_total{{kind=\"vote_send_to\", priority=\"critical\"}} {}\n",
            self.network
                .outbound_vote_send_to_by_priority(ConsensusMsgPriority::Critical)
        ));
        output.push_str(&format!(
            "consensus_net_outbound_total{{kind=\"vote_send_to\", priority=\"normal\"}} {}\n",
            self.network
                .outbound_vote_send_to_by_priority(ConsensusMsgPriority::Normal)
        ));
        output.push_str(&format!(
            "consensus_net_outbound_total{{kind=\"vote_broadcast\", priority=\"critical\"}} {}\n",
            self.network
                .outbound_vote_broadcast_by_priority(ConsensusMsgPriority::Critical)
        ));
        output.push_str(&format!(
            "consensus_net_outbound_total{{kind=\"vote_broadcast\", priority=\"normal\"}} {}\n",
            self.network
                .outbound_vote_broadcast_by_priority(ConsensusMsgPriority::Normal)
        ));
        output.push_str(&format!(
            "consensus_net_outbound_total{{kind=\"proposal_broadcast\", priority=\"critical\"}} {}\n",
            self.network.outbound_proposal_broadcast_by_priority(ConsensusMsgPriority::Critical)
        ));
        output.push_str(&format!(
            "consensus_net_outbound_total{{kind=\"proposal_broadcast\", priority=\"normal\"}} {}\n",
            self.network
                .outbound_proposal_broadcast_by_priority(ConsensusMsgPriority::Normal)
        ));
        output.push_str(&format!(
            "consensus_net_outbound_dropped_total{{priority=\"critical\"}} {}\n",
            self.network
                .outbound_dropped_by_priority(ConsensusMsgPriority::Critical)
        ));
        output.push_str(&format!(
            "consensus_net_outbound_dropped_total{{priority=\"normal\"}} {}\n",
            self.network
                .outbound_dropped_by_priority(ConsensusMsgPriority::Normal)
        ));
        output.push_str(&format!(
            "consensus_net_outbound_dropped_total{{priority=\"low\"}} {}\n",
            self.network
                .outbound_dropped_by_priority(ConsensusMsgPriority::Low)
        ));

        // Critical worker metrics
        output.push_str("\n# Critical worker metrics (T90.3)\n");
        output.push_str(&format!(
            "consensus_net_outbound_critical_total {}\n",
            self.network.outbound_critical_total()
        ));
        output.push_str(&format!(
            "consensus_net_outbound_critical_worker_total {}\n",
            self.network.outbound_critical_worker_total()
        ));

        let (wait_under_1ms, wait_1ms_to_10ms, wait_10ms_to_100ms, wait_over_100ms) =
            self.network.critical_wait_buckets();
        output.push_str(&format!(
            "consensus_net_critical_backpressure_wait_bucket{{le=\"0.001\"}} {}\n",
            wait_under_1ms
        ));
        output.push_str(&format!(
            "consensus_net_critical_backpressure_wait_bucket{{le=\"0.01\"}} {}\n",
            wait_under_1ms + wait_1ms_to_10ms
        ));
        output.push_str(&format!(
            "consensus_net_critical_backpressure_wait_bucket{{le=\"0.1\"}} {}\n",
            wait_under_1ms + wait_1ms_to_10ms + wait_10ms_to_100ms
        ));
        output.push_str(&format!(
            "consensus_net_critical_backpressure_wait_bucket{{le=\"+Inf\"}} {}\n",
            wait_under_1ms + wait_1ms_to_10ms + wait_10ms_to_100ms + wait_over_100ms
        ));

        // Consensus round duration metrics (T90.5)
        output.push_str("\n# Consensus round duration metrics (T90.5)\n");
        output.push_str(&format!(
            "consensus_view_duration_count {}\n",
            self.consensus_round.view_durations_count()
        ));
        output.push_str(&format!(
            "consensus_view_duration_total_ms {}\n",
            self.consensus_round.view_durations_total_ms()
        ));
        let (bucket_100ms, bucket_500ms, bucket_2s, bucket_inf) =
            self.consensus_round.bucket_counts();
        output.push_str(&format!(
            "consensus_view_duration_bucket{{le=\"0.1\"}} {}\n",
            bucket_100ms
        ));
        output.push_str(&format!(
            "consensus_view_duration_bucket{{le=\"0.5\"}} {}\n",
            bucket_500ms
        ));
        output.push_str(&format!(
            "consensus_view_duration_bucket{{le=\"2.0\"}} {}\n",
            bucket_2s
        ));
        output.push_str(&format!(
            "consensus_view_duration_bucket{{le=\"+Inf\"}} {}\n",
            bucket_inf
        ));

        // Per-peer metrics (T90.4)
        output.push_str(&self.peer_network.format_metrics());

        // P2P transport / PQC root metrics (T172, T205, T206, T226, Run 037 PQC).
        //
        // Run 043: wire `P2pMetrics::format_metrics()` (including the
        // `qbind_p2p_pqc_*` family declared in `P2pMetrics::format_metrics`)
        // into the live `/metrics` output served by
        // `metrics_http::format_metrics_output`. Prior to Run 043 the
        // `qbind_p2p_pqc_*` family was declared on `P2pMetrics` but the
        // aggregate `NodeMetrics::format_metrics` did not delegate to it, so
        // the Run 037/038/039/040/041/042 evidence runs could not observe
        // those counters on the live scrape endpoint. The single insertion
        // here also covers `format_metrics_with_crypto`, which composes its
        // output on top of `format_metrics`. Emitted exactly once.
        output.push('\n');
        output.push_str(&self.p2p.format_metrics());

        // Connection limit metrics (T105)
        output.push_str(&self.connection_limit.format_metrics());

        // Storage operation latency metrics (T107)
        output.push_str(&self.storage.format_metrics());

        // Commit latency metrics (T107)
        output.push_str(&self.commit.format_metrics());

        // Suite transition metrics (T124)
        output.push_str(&self.suite_transition.format_metrics());

        // Consensus progress metrics (T127)
        output.push_str(&self.progress.format_metrics());
        output.push_str(&self.restore_catchup.format_metrics());
        output.push_str(&self.binary_view_timeout.format_metrics());
        output.push_str(&self.committed_anchor.format_metrics());

        // Per-validator vote metrics with view lag (T128, T129)
        // Uses highest_seen_view from ViewLagMetrics to compute per-validator lag
        let highest_seen_view = self.view_lag.highest_seen_view();
        output.push_str(
            &self
                .validator_votes
                .format_metrics_with_view_lag(highest_seen_view),
        );

        // View lag metrics (T128)
        output.push_str(&self.view_lag.format_metrics());

        // Per-validator equivocation metrics (T129)
        output.push_str(&self.validator_equivocations.format_metrics());

        // KEM operation metrics (T137)
        output.push_str(&self.format_kem_metrics());

        // T154 Metrics - DevNet Performance & Observability
        output.push_str(&self.consensus_t154.format_metrics());
        output.push_str(&self.mempool.format_metrics());
        output.push_str(&self.execution.format_metrics());
        output.push_str(&self.signer_keystore.format_metrics());

        // HSM/PKCS#11 signer metrics (T211)
        output.push_str(&self.hsm.format_metrics());

        // Remote signer client metrics (T212)
        output.push_str(&self.remote_signer.format_metrics());

        // State snapshot metrics (T215)
        output.push_str(&self.snapshot.format_metrics());

        // Run 418: authenticated peer→validator consensus binding-gate metrics.
        output.push_str(&self.consensus_binding.format_metrics());

        output
    }

    /// Format KEM operation metrics in Prometheus-style text (T137).
    ///
    /// This formats the KEM metrics from KemOpMetrics into Prometheus format
    /// with appropriate metric names following the existing naming conventions.
    fn format_kem_metrics(&self) -> String {
        let kem = &self.kem_metrics;
        let mut output = String::new();
        output.push_str("\n# KEM operation metrics (T137)\n");

        // Total operation counts
        output.push_str(&format!(
            "qbind_net_kem_encaps_total {}\n",
            kem.encaps_total()
        ));
        output.push_str(&format!(
            "qbind_net_kem_decaps_total {}\n",
            kem.decaps_total()
        ));

        // Encapsulation latency buckets (cumulative histogram)
        let (encaps_0_1, encaps_1, encaps_10, encaps_inf) = kem.encaps_latency_buckets();
        output.push_str(&format!(
            "qbind_net_kem_encaps_latency_ms_bucket{{le=\"0.1\"}} {}\n",
            encaps_0_1
        ));
        output.push_str(&format!(
            "qbind_net_kem_encaps_latency_ms_bucket{{le=\"1\"}} {}\n",
            encaps_1
        ));
        output.push_str(&format!(
            "qbind_net_kem_encaps_latency_ms_bucket{{le=\"10\"}} {}\n",
            encaps_10
        ));
        output.push_str(&format!(
            "qbind_net_kem_encaps_latency_ms_bucket{{le=\"+Inf\"}} {}\n",
            encaps_inf
        ));
        output.push_str(&format!(
            "qbind_net_kem_encaps_latency_ms_count {}\n",
            encaps_inf
        ));

        // Decapsulation latency buckets (cumulative histogram)
        let (decaps_0_1, decaps_1, decaps_10, decaps_inf) = kem.decaps_latency_buckets();
        output.push_str(&format!(
            "qbind_net_kem_decaps_latency_ms_bucket{{le=\"0.1\"}} {}\n",
            decaps_0_1
        ));
        output.push_str(&format!(
            "qbind_net_kem_decaps_latency_ms_bucket{{le=\"1\"}} {}\n",
            decaps_1
        ));
        output.push_str(&format!(
            "qbind_net_kem_decaps_latency_ms_bucket{{le=\"10\"}} {}\n",
            decaps_10
        ));
        output.push_str(&format!(
            "qbind_net_kem_decaps_latency_ms_bucket{{le=\"+Inf\"}} {}\n",
            decaps_inf
        ));
        output.push_str(&format!(
            "qbind_net_kem_decaps_latency_ms_count {}\n",
            decaps_inf
        ));

        // Environment metrics (T162)
        if let Some(env_metrics) = self.environment() {
            output.push_str(&env_metrics.format_metrics());
        }

        // MainNet profile invariants gauge (T237)
        output.push_str("\n# MainNet profile invariants (T237)\n");
        output.push_str(&format!(
            "qbind_mainnet_profile_invariants_ok {}\n",
            self.mainnet_invariants_ok()
        ));

        // Run 031: timeout verification activation gauge.
        output.push_str("\n# Timeout verification activation (Run 031, C5)\n");
        output.push_str(&format!(
            "qbind_timeout_verification_active {}\n",
            self.timeout_verification_active()
        ));

        // Run 032: timeout verification signer-loaded gauge.
        output.push_str("# Timeout verification signer loaded (Run 032, C5)\n");
        output.push_str(&format!(
            "qbind_timeout_verification_signer_loaded {}\n",
            self.timeout_verification_signer_loaded()
        ));

        // Run 033: timeout verification key-provider gauges.
        output.push_str("# Timeout verification key provider (Run 033, C5)\n");
        output.push_str(&format!(
            "qbind_timeout_verification_key_provider_loaded {}\n",
            self.timeout_verification_key_provider_loaded()
        ));
        output.push_str(&format!(
            "qbind_timeout_verification_validator_count {}\n",
            self.timeout_verification_validator_count()
        ));

        // DAG coupling validation metrics (T191)
        output.push('\n');
        output.push_str(&self.dag_coupling.format_metrics());

        // Monetary engine telemetry metrics (T196)
        output.push_str(&self.monetary.format_metrics());

        // ------------------------------------------------------------------
        // Run 381: node/build/chain info + qbind-owned data-dir free space.
        //
        // Both are read-only, low-cardinality, and secret-free. Unknown values
        // render as `unknown` (build info) or the gauge is omitted (free bytes)
        // rather than panicking or fabricating data. No path/hostname/endpoint
        // label is ever emitted.
        // ------------------------------------------------------------------
        let version = sanitize_info_label(env!("CARGO_PKG_VERSION"));
        let build_id = sanitize_info_label(option_env!("QBIND_BUILD_ID").unwrap_or("unknown"));
        let git_commit =
            sanitize_info_label(option_env!("QBIND_GIT_COMMIT").unwrap_or("unknown"));
        let (env_label, chain_label) = match self.build_context.read() {
            Ok(guard) => match guard.as_ref() {
                Some(ctx) => (
                    sanitize_info_label(&ctx.env),
                    sanitize_info_label(&ctx.chain_id),
                ),
                None => ("unknown".to_string(), "unknown".to_string()),
            },
            Err(_) => ("unknown".to_string(), "unknown".to_string()),
        };
        output.push_str("\n# Node/build/chain info (Run 381)\n");
        output.push_str("# HELP qbind_node_build_info Static node build/chain info (labels only; value always 1).\n");
        output.push_str("# TYPE qbind_node_build_info gauge\n");
        output.push_str(&format!(
            "qbind_node_build_info{{version=\"{}\",build_id=\"{}\",git_commit=\"{}\",env=\"{}\",chain_id=\"{}\"}} 1\n",
            version, build_id, git_commit, env_label, chain_label
        ));

        // qbind-owned data-dir free-space gauge (value only; no path label).
        let free_bytes = match self.data_dir.read() {
            Ok(guard) => guard
                .as_ref()
                .and_then(|p| data_dir_free_bytes(p.as_path())),
            Err(_) => None,
        };
        if let Some(bytes) = free_bytes {
            output.push_str("\n# Data-dir free space (Run 381)\n");
            output.push_str("# HELP qbind_node_data_dir_free_bytes Free bytes on the filesystem backing the qbind data directory.\n");
            output.push_str("# TYPE qbind_node_data_dir_free_bytes gauge\n");
            output.push_str(&format!("qbind_node_data_dir_free_bytes {}\n", bytes));
        }

        output
    }

    /// Format metrics including crypto/PQC health section (T120).
    ///
    /// This method extends `format_metrics()` with a crypto-focused section that
    /// includes:
    /// - Per-suite signature verification metrics from `ConsensusSigMetrics`
    /// - KEMTLS handshake metrics (role-tagged) from `KemtlsMetrics`
    ///
    /// This allows answering:
    /// - "Which suite is being used?"
    /// - "How many verifications per suite?"
    /// - "Are any suites much slower than others?"
    /// - "Is KEMTLS handshake latency within expected ranges?"
    ///
    /// # Arguments
    ///
    /// * `consensus_sig_metrics` - Optional reference to consensus signature metrics
    /// * `kemtls_metrics` - Optional reference to KEMTLS handshake metrics
    pub fn format_metrics_with_crypto(
        &self,
        consensus_sig_metrics: Option<&qbind_consensus::ConsensusSigMetrics>,
        kemtls_metrics: Option<&crate::async_peer_manager::KemtlsMetrics>,
    ) -> String {
        let mut output = self.format_metrics();

        // Add crypto / PQC health section (T120)
        output.push_str("\n# Crypto / PQC metrics (T120)\n");

        // Per-suite consensus signature metrics
        if let Some(sig_metrics) = consensus_sig_metrics {
            output.push_str(&sig_metrics.format_per_suite_metrics());
        }

        // KEMTLS handshake metrics (role-tagged)
        if let Some(k_metrics) = kemtls_metrics {
            output.push_str(&k_metrics.format_metrics());
        }

        output
    }
}

// ============================================================================
// T208: State Pruning Metrics
// ============================================================================

/// Metrics for state pruning operations (T208).
///
/// Tracks pruning activity and state size for monitoring state growth.
///
/// # Prometheus Metrics
///
/// - `qbind_state_prune_runs_total` - Total number of pruning runs
/// - `qbind_state_prune_keys_scanned_total` - Total keys scanned during pruning
/// - `qbind_state_prune_keys_pruned_total` - Total keys actually pruned
/// - `qbind_state_prune_last_height` - Height at which last pruning occurred
/// - `qbind_state_prune_duration_ms_total` - Total time spent pruning (ms)
/// - `qbind_state_size_bytes` - Estimated state size (gauge)
#[derive(Debug, Default)]
pub struct StatePruneMetrics {
    /// Total number of pruning runs.
    prune_runs_total: AtomicU64,

    /// Total keys scanned during all pruning operations.
    keys_scanned_total: AtomicU64,

    /// Total keys actually pruned (deleted).
    keys_pruned_total: AtomicU64,

    /// Height at which the last pruning run was triggered.
    last_prune_height: AtomicU64,

    /// Total time spent pruning in milliseconds.
    prune_duration_ms_total: AtomicU64,

    /// Estimated state size in bytes (gauge, updated periodically).
    state_size_bytes: AtomicU64,
}

impl StatePruneMetrics {
    /// Create a new metrics instance with all counters at zero.
    pub fn new() -> Self {
        Self::default()
    }

    // ========================================================================
    // Getters
    // ========================================================================

    /// Get total number of pruning runs.
    pub fn prune_runs_total(&self) -> u64 {
        self.prune_runs_total.load(Ordering::Relaxed)
    }

    /// Get total keys scanned during pruning.
    pub fn keys_scanned_total(&self) -> u64 {
        self.keys_scanned_total.load(Ordering::Relaxed)
    }

    /// Get total keys pruned.
    pub fn keys_pruned_total(&self) -> u64 {
        self.keys_pruned_total.load(Ordering::Relaxed)
    }

    /// Get height of last pruning run.
    pub fn last_prune_height(&self) -> u64 {
        self.last_prune_height.load(Ordering::Relaxed)
    }

    /// Get total pruning duration in milliseconds.
    pub fn prune_duration_ms_total(&self) -> u64 {
        self.prune_duration_ms_total.load(Ordering::Relaxed)
    }

    /// Get estimated state size in bytes.
    pub fn state_size_bytes(&self) -> u64 {
        self.state_size_bytes.load(Ordering::Relaxed)
    }

    // ========================================================================
    // Recording Methods
    // ========================================================================

    /// Record a completed pruning operation.
    ///
    /// # Arguments
    ///
    /// * `height` - Block height at which pruning was triggered
    /// * `stats` - Statistics from the pruning operation
    pub fn record_prune_operation(&self, height: u64, stats: &qbind_ledger::PruneStats) {
        self.prune_runs_total.fetch_add(1, Ordering::Relaxed);
        self.keys_scanned_total
            .fetch_add(stats.keys_scanned, Ordering::Relaxed);
        self.keys_pruned_total
            .fetch_add(stats.keys_pruned, Ordering::Relaxed);
        self.last_prune_height.store(height, Ordering::Relaxed);
        self.prune_duration_ms_total
            .fetch_add(stats.duration_ms, Ordering::Relaxed);
    }

    /// Update the estimated state size gauge.
    ///
    /// # Arguments
    ///
    /// * `size_bytes` - Current estimated state size in bytes
    pub fn set_state_size_bytes(&self, size_bytes: u64) {
        self.state_size_bytes.store(size_bytes, Ordering::Relaxed);
    }

    // ========================================================================
    // Prometheus Formatting
    // ========================================================================

    /// Format metrics in Prometheus text exposition format.
    pub fn format_metrics(&self) -> String {
        let mut output = String::new();
        output.push_str("# HELP qbind_state_prune_runs_total Total number of state pruning runs\n");
        output.push_str("# TYPE qbind_state_prune_runs_total counter\n");
        output.push_str(&format!(
            "qbind_state_prune_runs_total {}\n",
            self.prune_runs_total()
        ));

        output.push_str(
            "# HELP qbind_state_prune_keys_scanned_total Total keys scanned during pruning\n",
        );
        output.push_str("# TYPE qbind_state_prune_keys_scanned_total counter\n");
        output.push_str(&format!(
            "qbind_state_prune_keys_scanned_total {}\n",
            self.keys_scanned_total()
        ));

        output.push_str("# HELP qbind_state_prune_keys_pruned_total Total keys pruned\n");
        output.push_str("# TYPE qbind_state_prune_keys_pruned_total counter\n");
        output.push_str(&format!(
            "qbind_state_prune_keys_pruned_total {}\n",
            self.keys_pruned_total()
        ));

        output.push_str(
            "# HELP qbind_state_prune_last_height Height at which last pruning occurred\n",
        );
        output.push_str("# TYPE qbind_state_prune_last_height gauge\n");
        output.push_str(&format!(
            "qbind_state_prune_last_height {}\n",
            self.last_prune_height()
        ));

        output.push_str(
            "# HELP qbind_state_prune_duration_ms_total Total time spent pruning in milliseconds\n",
        );
        output.push_str("# TYPE qbind_state_prune_duration_ms_total counter\n");
        output.push_str(&format!(
            "qbind_state_prune_duration_ms_total {}\n",
            self.prune_duration_ms_total()
        ));

        output.push_str("# HELP qbind_state_size_bytes Estimated state size in bytes\n");
        output.push_str("# TYPE qbind_state_size_bytes gauge\n");
        output.push_str(&format!(
            "qbind_state_size_bytes {}\n",
            self.state_size_bytes()
        ));

        output
    }
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn network_metrics_counters_work() {
        let metrics = NetworkMetrics::new();

        assert_eq!(metrics.inbound_vote_total(), 0);
        assert_eq!(metrics.inbound_proposal_total(), 0);
        assert_eq!(metrics.outbound_vote_broadcast_total(), 0);

        metrics.inc_inbound_vote();
        metrics.inc_inbound_vote();
        metrics.inc_inbound_proposal();
        metrics.inc_outbound_vote_broadcast();
        metrics.inc_outbound_dropped();

        assert_eq!(metrics.inbound_vote_total(), 2);
        assert_eq!(metrics.inbound_proposal_total(), 1);
        assert_eq!(metrics.outbound_vote_broadcast_total(), 1);
        assert_eq!(metrics.outbound_dropped_total(), 1);
    }

    #[test]
    fn runtime_metrics_counters_work() {
        let metrics = RuntimeMetrics::new();

        assert_eq!(metrics.events_tick_total(), 0);
        assert_eq!(metrics.events_incoming_message_total(), 0);

        metrics.inc_events_tick();
        metrics.inc_events_tick();
        metrics.inc_events_incoming_message();

        assert_eq!(metrics.events_tick_total(), 2);
        assert_eq!(metrics.events_incoming_message_total(), 1);
    }

    #[test]
    fn kem_metrics_formatting() {
        let metrics = NodeMetrics::new();

        // Manually record some KEM operations
        metrics
            .kem_metrics()
            .record_encaps(Duration::from_micros(50));
        metrics
            .kem_metrics()
            .record_encaps(Duration::from_millis(5));
        metrics
            .kem_metrics()
            .record_decaps(Duration::from_micros(200));

        // Format metrics and check that KEM metrics are present
        let formatted = metrics.format_metrics();

        // Check that KEM metric names are present
        assert!(formatted.contains("qbind_net_kem_encaps_total"));
        assert!(formatted.contains("qbind_net_kem_decaps_total"));
        assert!(formatted.contains("qbind_net_kem_encaps_latency_ms_bucket"));
        assert!(formatted.contains("qbind_net_kem_decaps_latency_ms_bucket"));
        assert!(formatted.contains("qbind_net_kem_encaps_latency_ms_count"));
        assert!(formatted.contains("qbind_net_kem_decaps_latency_ms_count"));

        // Check that values are non-zero
        assert!(formatted.contains("qbind_net_kem_encaps_total 2"));
        assert!(formatted.contains("qbind_net_kem_decaps_total 1"));
    }

    #[test]
    fn spawn_blocking_metrics_latency_buckets() {
        let metrics = SpawnBlockingMetrics::new();

        // Test different latency buckets
        metrics.record_blocking_duration(Duration::from_micros(500)); // < 1ms
        metrics.record_blocking_duration(Duration::from_millis(5)); // 1ms - 10ms
        metrics.record_blocking_duration(Duration::from_millis(50)); // 10ms - 100ms
        metrics.record_blocking_duration(Duration::from_millis(150)); // > 100ms

        assert_eq!(metrics.spawn_blocking_total(), 4);
        assert_eq!(metrics.latency_under_1ms(), 1);
        assert_eq!(metrics.latency_1ms_to_10ms(), 1);
        assert_eq!(metrics.latency_10ms_to_100ms(), 1);
        assert_eq!(metrics.latency_over_100ms(), 1);
    }

    #[test]
    fn node_metrics_aggregates_all_categories() {
        let metrics = NodeMetrics::new();

        metrics.network().inc_inbound_vote();
        metrics.runtime().inc_events_tick();
        metrics.spawn_blocking().inc_spawn_blocking();

        assert_eq!(metrics.network().inbound_vote_total(), 1);
        assert_eq!(metrics.runtime().events_tick_total(), 1);
        assert_eq!(metrics.spawn_blocking().spawn_blocking_total(), 1);
    }

    #[test]
    fn node_metrics_format_produces_valid_output() {
        let metrics = NodeMetrics::new();

        metrics.network().inc_inbound_vote();
        metrics.network().inc_inbound_proposal();
        metrics.runtime().inc_events_tick();
        metrics
            .spawn_blocking()
            .record_blocking_duration(Duration::from_micros(500));

        let output = metrics.format_metrics();

        assert!(output.contains("consensus_net_inbound_total{kind=\"vote\"} 1"));
        assert!(output.contains("consensus_net_inbound_total{kind=\"proposal\"} 1"));
        assert!(output.contains("consensus_events_total{kind=\"tick\"} 1"));
        assert!(output.contains("consensus_net_spawn_blocking_total 1"));
    }

    #[test]
    fn network_metrics_queue_depth_gauge() {
        let metrics = NetworkMetrics::new();

        assert_eq!(metrics.outbound_queue_depth(), 0);

        metrics.set_outbound_queue_depth(42);
        assert_eq!(metrics.outbound_queue_depth(), 42);

        metrics.set_outbound_queue_depth(0);
        assert_eq!(metrics.outbound_queue_depth(), 0);
    }

    #[test]
    fn node_metrics_channel_config_defaults_in_format() {
        let metrics = NodeMetrics::new();
        let output = metrics.format_metrics();

        // Without setting config, defaults should be output
        assert!(output.contains("consensus_channel_config{kind=\"event\"} 1024"));
        assert!(output.contains("consensus_channel_config{kind=\"outbound_command\"} 1024"));
        assert!(output.contains("consensus_channel_config{kind=\"async_peer_inbound\"} 1024"));
        assert!(output.contains("consensus_channel_config{kind=\"async_peer_outbound\"} 256"));
    }

    #[test]
    fn node_metrics_channel_config_custom_in_format() {
        let metrics = NodeMetrics::new();

        let config = ChannelCapacityConfig::new()
            .with_consensus_event_capacity(2048)
            .with_outbound_command_capacity(512)
            .with_async_peer_inbound_capacity(4096)
            .with_async_peer_outbound_capacity(128);

        metrics.set_channel_config(config);
        let output = metrics.format_metrics();

        assert!(output.contains("consensus_channel_config{kind=\"event\"} 2048"));
        assert!(output.contains("consensus_channel_config{kind=\"outbound_command\"} 512"));
        assert!(output.contains("consensus_channel_config{kind=\"async_peer_inbound\"} 4096"));
        assert!(output.contains("consensus_channel_config{kind=\"async_peer_outbound\"} 128"));
    }

    // ========================================================================
    // Per-peer metrics tests (T90.4)
    // ========================================================================

    #[test]
    fn peer_network_metrics_new_creates_empty_instance() {
        let metrics = PeerNetworkMetrics::new();
        assert_eq!(metrics.tracked_peer_count(), 0);
        assert_eq!(metrics.overflow_peer_count(), 0);
    }

    #[test]
    fn peer_network_metrics_tracks_inbound_by_peer() {
        let metrics = PeerNetworkMetrics::new();
        let peer1 = PeerId(1);
        let peer2 = PeerId(2);

        metrics.inc_inbound(peer1, InboundMsgKind::Vote);
        metrics.inc_inbound(peer1, InboundMsgKind::Vote);
        metrics.inc_inbound(peer1, InboundMsgKind::Proposal);
        metrics.inc_inbound(peer2, InboundMsgKind::Vote);

        assert_eq!(metrics.tracked_peer_count(), 2);

        let (votes1, proposals1, other1) = metrics.peer_inbound_counts(peer1).unwrap();
        assert_eq!(votes1, 2);
        assert_eq!(proposals1, 1);
        assert_eq!(other1, 0);

        let (votes2, proposals2, other2) = metrics.peer_inbound_counts(peer2).unwrap();
        assert_eq!(votes2, 1);
        assert_eq!(proposals2, 0);
        assert_eq!(other2, 0);
    }

    #[test]
    fn peer_network_metrics_tracks_disconnect_by_peer() {
        let metrics = PeerNetworkMetrics::new();
        let peer = PeerId(42);

        metrics.inc_disconnect(peer, DisconnectReason::Eof);
        metrics.inc_disconnect(peer, DisconnectReason::Error);
        metrics.inc_disconnect(peer, DisconnectReason::Error);
        metrics.inc_disconnect(peer, DisconnectReason::Shutdown);

        let (eof, error, shutdown) = metrics.peer_disconnect_counts(peer).unwrap();
        assert_eq!(eof, 1);
        assert_eq!(error, 2);
        assert_eq!(shutdown, 1);
    }

    #[test]
    fn peer_network_metrics_tracks_outbound_by_peer_and_priority() {
        let metrics = PeerNetworkMetrics::new();
        let peer = PeerId(10);

        metrics.inc_outbound(
            peer,
            OutboundMsgKind::VoteSendTo,
            ConsensusMsgPriority::Critical,
        );
        metrics.inc_outbound(
            peer,
            OutboundMsgKind::VoteBroadcast,
            ConsensusMsgPriority::Normal,
        );
        metrics.inc_outbound(
            peer,
            OutboundMsgKind::ProposalBroadcast,
            ConsensusMsgPriority::Low,
        );

        // Verify peer is tracked
        assert_eq!(metrics.tracked_peer_count(), 1);

        // Verify in format output
        let output = metrics.format_metrics();
        assert!(output.contains("consensus_net_peer_outbound_total{peer=\"10\",kind=\"vote_send_to\",priority=\"critical\"} 1"));
        assert!(output.contains("consensus_net_peer_outbound_total{peer=\"10\",kind=\"vote_broadcast\",priority=\"normal\"} 1"));
        assert!(output.contains("consensus_net_peer_outbound_total{peer=\"10\",kind=\"proposal_broadcast\",priority=\"low\"} 1"));
    }

    #[test]
    fn peer_network_metrics_tracks_outbound_drops() {
        let metrics = PeerNetworkMetrics::new();
        let peer = PeerId(99);

        metrics.inc_outbound_drop(peer);
        metrics.inc_outbound_drop(peer);

        let output = metrics.format_metrics();
        assert!(output.contains("consensus_net_peer_outbound_drop_total{peer=\"99\"} 2"));
    }

    #[test]
    fn peer_network_metrics_respects_max_tracked_peers() {
        let metrics = PeerNetworkMetrics::new();

        // Add more peers than the limit
        for i in 0..MAX_TRACKED_PEERS + 10 {
            let peer = PeerId(i as u64);
            metrics.inc_inbound(peer, InboundMsgKind::Vote);
        }

        // Should cap at MAX_TRACKED_PEERS
        assert_eq!(metrics.tracked_peer_count(), MAX_TRACKED_PEERS);
        // Should have overflow count
        assert_eq!(metrics.overflow_peer_count(), 10);
    }

    #[test]
    fn peer_network_metrics_format_includes_overflow() {
        let metrics = PeerNetworkMetrics::new();

        // Add more peers than the limit
        for i in 0..MAX_TRACKED_PEERS + 5 {
            let peer = PeerId(i as u64);
            metrics.inc_inbound(peer, InboundMsgKind::Vote);
        }

        let output = metrics.format_metrics();
        assert!(output.contains("consensus_net_peer_overflow_count 5"));
        assert!(
            output.contains("consensus_net_peer_inbound_total{peer=\"overflow\",kind=\"vote\"} 5")
        );
    }

    #[test]
    fn peer_network_metrics_format_skips_zero_counts() {
        let metrics = PeerNetworkMetrics::new();
        let peer = PeerId(1);

        // Only increment vote, not proposal
        metrics.inc_inbound(peer, InboundMsgKind::Vote);

        let output = metrics.format_metrics();
        // Should contain vote metric
        assert!(output.contains("consensus_net_peer_inbound_total{peer=\"1\",kind=\"vote\"} 1"));
        // Should NOT contain proposal metric for this peer (would be 0)
        assert!(!output.contains("consensus_net_peer_inbound_total{peer=\"1\",kind=\"proposal\"}"));
    }

    #[test]
    fn node_metrics_includes_peer_metrics() {
        let metrics = NodeMetrics::new();
        let peer = PeerId(42);

        metrics
            .peer_network()
            .inc_inbound(peer, InboundMsgKind::Vote);
        metrics
            .peer_network()
            .inc_disconnect(peer, DisconnectReason::Eof);

        let output = metrics.format_metrics();
        assert!(output.contains("# Per-peer network metrics (T90.4)"));
        assert!(output.contains("consensus_net_peer_inbound_total{peer=\"42\",kind=\"vote\"} 1"));
        assert!(
            output.contains("consensus_net_peer_disconnect_total{peer=\"42\",reason=\"eof\"} 1")
        );
    }

    #[test]
    fn peer_id_representation_is_decimal() {
        let metrics = PeerNetworkMetrics::new();
        let peer = PeerId(12345);

        metrics.inc_inbound(peer, InboundMsgKind::Vote);

        let output = metrics.format_metrics();
        // Verify decimal representation is used
        assert!(output.contains("peer=\"12345\""));
        // Should NOT be hex or other format
        assert!(!output.contains("peer=\"0x"));
    }

    // ========================================================================
    // Consensus round metrics tests (T90.5)
    // ========================================================================

    #[test]
    fn consensus_round_metrics_new_creates_zero_counters() {
        let metrics = ConsensusRoundMetrics::new();
        assert_eq!(metrics.view_durations_count(), 0);
        assert_eq!(metrics.view_durations_total_ms(), 0);
        let (b100, b500, b2s, binf) = metrics.bucket_counts();
        assert_eq!(b100, 0);
        assert_eq!(b500, 0);
        assert_eq!(b2s, 0);
        assert_eq!(binf, 0);
    }

    #[test]
    fn consensus_round_metrics_record_view_duration_updates_count_and_total() {
        let metrics = ConsensusRoundMetrics::new();

        metrics.record_view_duration(Duration::from_millis(50));
        assert_eq!(metrics.view_durations_count(), 1);
        assert_eq!(metrics.view_durations_total_ms(), 50);

        metrics.record_view_duration(Duration::from_millis(100));
        assert_eq!(metrics.view_durations_count(), 2);
        assert_eq!(metrics.view_durations_total_ms(), 150);
    }

    #[test]
    fn consensus_round_metrics_bucket_under_100ms() {
        let metrics = ConsensusRoundMetrics::new();

        // 50ms should be in all buckets
        metrics.record_view_duration(Duration::from_millis(50));

        let (b100, b500, b2s, binf) = metrics.bucket_counts();
        assert_eq!(b100, 1, "50ms should be in <100ms bucket");
        assert_eq!(b500, 1, "50ms should be in <500ms bucket");
        assert_eq!(b2s, 1, "50ms should be in <2s bucket");
        assert_eq!(binf, 1, "50ms should be in +Inf bucket");
    }

    #[test]
    fn consensus_round_metrics_bucket_100ms_to_500ms() {
        let metrics = ConsensusRoundMetrics::new();

        // 200ms should be in 500ms, 2s, and inf buckets, but not 100ms
        metrics.record_view_duration(Duration::from_millis(200));

        let (b100, b500, b2s, binf) = metrics.bucket_counts();
        assert_eq!(b100, 0, "200ms should NOT be in <100ms bucket");
        assert_eq!(b500, 1, "200ms should be in <500ms bucket");
        assert_eq!(b2s, 1, "200ms should be in <2s bucket");
        assert_eq!(binf, 1, "200ms should be in +Inf bucket");
    }

    #[test]
    fn consensus_round_metrics_bucket_500ms_to_2s() {
        let metrics = ConsensusRoundMetrics::new();

        // 1000ms should be in 2s and inf buckets only
        metrics.record_view_duration(Duration::from_millis(1000));

        let (b100, b500, b2s, binf) = metrics.bucket_counts();
        assert_eq!(b100, 0, "1000ms should NOT be in <100ms bucket");
        assert_eq!(b500, 0, "1000ms should NOT be in <500ms bucket");
        assert_eq!(b2s, 1, "1000ms should be in <2s bucket");
        assert_eq!(binf, 1, "1000ms should be in +Inf bucket");
    }

    #[test]
    fn consensus_round_metrics_bucket_over_2s() {
        let metrics = ConsensusRoundMetrics::new();

        // 3000ms should only be in inf bucket
        metrics.record_view_duration(Duration::from_millis(3000));

        let (b100, b500, b2s, binf) = metrics.bucket_counts();
        assert_eq!(b100, 0, "3000ms should NOT be in <100ms bucket");
        assert_eq!(b500, 0, "3000ms should NOT be in <500ms bucket");
        assert_eq!(b2s, 0, "3000ms should NOT be in <2s bucket");
        assert_eq!(binf, 1, "3000ms should be in +Inf bucket");
    }

    #[test]
    fn consensus_round_metrics_multiple_durations() {
        let metrics = ConsensusRoundMetrics::new();

        // Mix of durations
        metrics.record_view_duration(Duration::from_millis(50)); // All buckets
        metrics.record_view_duration(Duration::from_millis(200)); // 500ms, 2s, inf
        metrics.record_view_duration(Duration::from_millis(1000)); // 2s, inf
        metrics.record_view_duration(Duration::from_millis(3000)); // inf only

        assert_eq!(metrics.view_durations_count(), 4);
        assert_eq!(metrics.view_durations_total_ms(), 4250);

        let (b100, b500, b2s, binf) = metrics.bucket_counts();
        assert_eq!(b100, 1, "Only 50ms in <100ms");
        assert_eq!(b500, 2, "50ms and 200ms in <500ms");
        assert_eq!(b2s, 3, "50ms, 200ms, 1000ms in <2s");
        assert_eq!(binf, 4, "All in +Inf");
    }

    #[test]
    fn node_metrics_includes_consensus_round_metrics() {
        let metrics = NodeMetrics::new();

        metrics
            .consensus_round()
            .record_view_duration(Duration::from_millis(50));
        metrics
            .consensus_round()
            .record_view_duration(Duration::from_millis(200));

        let output = metrics.format_metrics();
        assert!(output.contains("# Consensus round duration metrics (T90.5)"));
        assert!(output.contains("consensus_view_duration_count 2"));
        assert!(output.contains("consensus_view_duration_total_ms 250"));
        assert!(output.contains("consensus_view_duration_bucket{le=\"0.1\"} 1"));
        assert!(output.contains("consensus_view_duration_bucket{le=\"0.5\"} 2"));
        assert!(output.contains("consensus_view_duration_bucket{le=\"2.0\"} 2"));
        assert!(output.contains("consensus_view_duration_bucket{le=\"+Inf\"} 2"));
    }

    #[test]
    fn consensus_round_metrics_default_impl() {
        let metrics: ConsensusRoundMetrics = Default::default();
        assert_eq!(metrics.view_durations_count(), 0);
    }

    // ========================================================================
    // StorageMetrics tests (T107)
    // ========================================================================

    #[test]
    fn storage_metrics_new_creates_zero_counters() {
        let metrics = StorageMetrics::new();
        assert_eq!(metrics.op_count(StorageOp::PutBlock), 0);
        assert_eq!(metrics.op_count(StorageOp::PutQc), 0);
        assert_eq!(metrics.op_count(StorageOp::PutLastCommitted), 0);
        assert_eq!(metrics.op_count(StorageOp::PutCurrentEpoch), 0);
        assert_eq!(metrics.op_count(StorageOp::GetBlock), 0);
        assert_eq!(metrics.op_count(StorageOp::GetQc), 0);
        assert_eq!(metrics.op_count(StorageOp::GetLastCommitted), 0);
        assert_eq!(metrics.op_count(StorageOp::GetCurrentEpoch), 0);
    }

    #[test]
    fn storage_metrics_record_updates_count_and_total() {
        let metrics = StorageMetrics::new();

        metrics.record(StorageOp::PutBlock, Duration::from_millis(5));
        assert_eq!(metrics.op_count(StorageOp::PutBlock), 1);
        assert_eq!(metrics.op_total_ms(StorageOp::PutBlock), 5);

        metrics.record(StorageOp::PutBlock, Duration::from_millis(10));
        assert_eq!(metrics.op_count(StorageOp::PutBlock), 2);
        assert_eq!(metrics.op_total_ms(StorageOp::PutBlock), 15);
    }

    #[test]
    fn storage_metrics_buckets_under_1ms() {
        let metrics = StorageMetrics::new();

        // 500 microseconds should be in the <1ms bucket
        metrics.record(StorageOp::PutBlock, Duration::from_micros(500));

        let (b1, b10, b100, over) = metrics.op_buckets(StorageOp::PutBlock);
        assert_eq!(b1, 1, "500us should be in <1ms bucket");
        assert_eq!(b10, 0);
        assert_eq!(b100, 0);
        assert_eq!(over, 0);
    }

    #[test]
    fn storage_metrics_buckets_1ms_to_10ms() {
        let metrics = StorageMetrics::new();

        // 5ms should be in the 1-10ms bucket
        metrics.record(StorageOp::PutQc, Duration::from_millis(5));

        let (b1, b10, b100, over) = metrics.op_buckets(StorageOp::PutQc);
        assert_eq!(b1, 0);
        assert_eq!(b10, 1, "5ms should be in 1-10ms bucket");
        assert_eq!(b100, 0);
        assert_eq!(over, 0);
    }

    #[test]
    fn storage_metrics_buckets_10ms_to_100ms() {
        let metrics = StorageMetrics::new();

        // 50ms should be in the 10-100ms bucket
        metrics.record(StorageOp::PutLastCommitted, Duration::from_millis(50));

        let (b1, b10, b100, over) = metrics.op_buckets(StorageOp::PutLastCommitted);
        assert_eq!(b1, 0);
        assert_eq!(b10, 0);
        assert_eq!(b100, 1, "50ms should be in 10-100ms bucket");
        assert_eq!(over, 0);
    }

    #[test]
    fn storage_metrics_buckets_over_100ms() {
        let metrics = StorageMetrics::new();

        // 150ms should be in the >100ms bucket
        metrics.record(StorageOp::PutCurrentEpoch, Duration::from_millis(150));

        let (b1, b10, b100, over) = metrics.op_buckets(StorageOp::PutCurrentEpoch);
        assert_eq!(b1, 0);
        assert_eq!(b10, 0);
        assert_eq!(b100, 0);
        assert_eq!(over, 1, "150ms should be in >100ms bucket");
    }

    #[test]
    fn storage_metrics_all_operations() {
        let metrics = StorageMetrics::new();

        // Record for all operations
        metrics.record(StorageOp::PutBlock, Duration::from_millis(1));
        metrics.record(StorageOp::PutQc, Duration::from_millis(2));
        metrics.record(StorageOp::PutLastCommitted, Duration::from_millis(3));
        metrics.record(StorageOp::PutCurrentEpoch, Duration::from_millis(4));
        metrics.record(StorageOp::GetBlock, Duration::from_millis(5));
        metrics.record(StorageOp::GetQc, Duration::from_millis(6));
        metrics.record(StorageOp::GetLastCommitted, Duration::from_millis(7));
        metrics.record(StorageOp::GetCurrentEpoch, Duration::from_millis(8));

        assert_eq!(metrics.op_count(StorageOp::PutBlock), 1);
        assert_eq!(metrics.op_count(StorageOp::PutQc), 1);
        assert_eq!(metrics.op_count(StorageOp::PutLastCommitted), 1);
        assert_eq!(metrics.op_count(StorageOp::PutCurrentEpoch), 1);
        assert_eq!(metrics.op_count(StorageOp::GetBlock), 1);
        assert_eq!(metrics.op_count(StorageOp::GetQc), 1);
        assert_eq!(metrics.op_count(StorageOp::GetLastCommitted), 1);
        assert_eq!(metrics.op_count(StorageOp::GetCurrentEpoch), 1);
    }

    #[test]
    fn storage_metrics_format_includes_all_ops() {
        let metrics = StorageMetrics::new();

        metrics.record(StorageOp::PutBlock, Duration::from_millis(5));
        metrics.record(StorageOp::GetBlock, Duration::from_micros(500));

        let output = metrics.format_metrics();

        // Check that the output includes expected metric names
        assert!(output.contains("# Storage operation latency metrics (T107)"));
        assert!(output.contains("eezo_storage_op_duration_ms_count{op=\"put_block\"} 1"));
        assert!(output.contains("eezo_storage_op_duration_ms_sum{op=\"put_block\"} 5"));
        assert!(output.contains("eezo_storage_op_duration_ms_count{op=\"get_block\"} 1"));
        assert!(output.contains("eezo_storage_op_duration_ms_sum{op=\"get_block\"} 0"));
        // 500us rounds to 0ms
    }

    #[test]
    fn storage_op_label() {
        assert_eq!(StorageOp::PutBlock.label(), "put_block");
        assert_eq!(StorageOp::PutQc.label(), "put_qc");
        assert_eq!(StorageOp::PutLastCommitted.label(), "put_last_committed");
        assert_eq!(StorageOp::PutCurrentEpoch.label(), "put_current_epoch");
        assert_eq!(StorageOp::GetBlock.label(), "get_block");
        assert_eq!(StorageOp::GetQc.label(), "get_qc");
        assert_eq!(StorageOp::GetLastCommitted.label(), "get_last_committed");
        assert_eq!(StorageOp::GetCurrentEpoch.label(), "get_current_epoch");
    }

    // ========================================================================
    // CommitMetrics tests (T107)
    // ========================================================================

    #[test]
    fn commit_metrics_new_creates_zero_counters() {
        let metrics = CommitMetrics::new();
        assert_eq!(metrics.commit_count(), 0);
        assert_eq!(metrics.commit_total_ms(), 0);
        let (b1, b10, b100, over) = metrics.bucket_counts();
        assert_eq!(b1, 0);
        assert_eq!(b10, 0);
        assert_eq!(b100, 0);
        assert_eq!(over, 0);
    }

    #[test]
    fn commit_metrics_record_updates_count_and_total() {
        let metrics = CommitMetrics::new();

        metrics.record_commit(Duration::from_millis(5));
        assert_eq!(metrics.commit_count(), 1);
        assert_eq!(metrics.commit_total_ms(), 5);

        metrics.record_commit(Duration::from_millis(10));
        assert_eq!(metrics.commit_count(), 2);
        assert_eq!(metrics.commit_total_ms(), 15);
    }

    #[test]
    fn commit_metrics_buckets_under_1ms() {
        let metrics = CommitMetrics::new();

        metrics.record_commit(Duration::from_micros(500));

        let (b1, b10, b100, over) = metrics.bucket_counts();
        assert_eq!(b1, 1, "500us should be in <1ms bucket");
        assert_eq!(b10, 0);
        assert_eq!(b100, 0);
        assert_eq!(over, 0);
    }

    #[test]
    fn commit_metrics_buckets_1ms_to_10ms() {
        let metrics = CommitMetrics::new();

        metrics.record_commit(Duration::from_millis(5));

        let (b1, b10, b100, over) = metrics.bucket_counts();
        assert_eq!(b1, 0);
        assert_eq!(b10, 1, "5ms should be in 1-10ms bucket");
        assert_eq!(b100, 0);
        assert_eq!(over, 0);
    }

    #[test]
    fn commit_metrics_buckets_10ms_to_100ms() {
        let metrics = CommitMetrics::new();

        metrics.record_commit(Duration::from_millis(50));

        let (b1, b10, b100, over) = metrics.bucket_counts();
        assert_eq!(b1, 0);
        assert_eq!(b10, 0);
        assert_eq!(b100, 1, "50ms should be in 10-100ms bucket");
        assert_eq!(over, 0);
    }

    #[test]
    fn commit_metrics_buckets_over_100ms() {
        let metrics = CommitMetrics::new();

        metrics.record_commit(Duration::from_millis(150));

        let (b1, b10, b100, over) = metrics.bucket_counts();
        assert_eq!(b1, 0);
        assert_eq!(b10, 0);
        assert_eq!(b100, 0);
        assert_eq!(over, 1, "150ms should be in >100ms bucket");
    }

    #[test]
    fn commit_metrics_format_output() {
        let metrics = CommitMetrics::new();

        metrics.record_commit(Duration::from_millis(5));
        metrics.record_commit(Duration::from_millis(50));

        let output = metrics.format_metrics();

        assert!(output.contains("# Commit latency metrics (T107)"));
        assert!(output.contains("eezo_commit_latency_ms_count 2"));
        assert!(output.contains("eezo_commit_latency_ms_sum 55"));
    }

    #[test]
    fn node_metrics_includes_storage_metrics() {
        let metrics = NodeMetrics::new();

        metrics
            .storage()
            .record(StorageOp::PutBlock, Duration::from_millis(5));

        let output = metrics.format_metrics();
        assert!(output.contains("# Storage operation latency metrics (T107)"));
        assert!(output.contains("eezo_storage_op_duration_ms_count{op=\"put_block\"} 1"));
    }

    #[test]
    fn node_metrics_includes_commit_metrics() {
        let metrics = NodeMetrics::new();

        metrics.commit().record_commit(Duration::from_millis(5));

        let output = metrics.format_metrics();
        assert!(output.contains("# Commit latency metrics (T107)"));
        assert!(output.contains("eezo_commit_latency_ms_count 1"));
    }

    #[test]
    fn node_metrics_includes_b14_view_timeout_metrics_at_zero() {
        let metrics = NodeMetrics::new();

        let output = metrics.format_metrics();

        assert!(output.contains("# Binary view-timeout metrics (B14)"));
        assert!(output.contains("qbind_consensus_view_timeouts_emitted_total 0"));
        assert!(output.contains("qbind_consensus_inbound_timeouts_delivered_total 0"));
        assert!(output.contains("qbind_consensus_inbound_timeouts_engine_accepted_total 0"));
        assert!(output.contains("qbind_consensus_timeout_certificates_formed_total 0"));
        assert!(output.contains("qbind_consensus_outbound_new_views_sent_total 0"));
        assert!(output.contains("qbind_consensus_inbound_new_views_delivered_total 0"));
        assert!(output.contains("qbind_consensus_inbound_new_views_engine_accepted_total 0"));
        assert!(output.contains("qbind_consensus_view_timeout_advances_total 0"));
        assert!(output.contains("qbind_consensus_view_timeout_decode_failures_total 0"));
        assert!(output.contains("qbind_consensus_view_timeout_engine_rejects_total 0"));
        assert!(output.contains("consensus_net_inbound_total{kind=\"vote\"} 0"));
    }

    #[test]
    fn binary_view_timeout_metrics_format_exact_values() {
        let metrics = BinaryViewTimeoutMetrics::new();

        metrics.set(1, 2, 3, 4, 5, 6, 7, 8, 9, 10);
        let output = metrics.format_metrics();

        assert!(output.contains("qbind_consensus_view_timeouts_emitted_total 1"));
        assert!(output.contains("qbind_consensus_inbound_timeouts_delivered_total 2"));
        assert!(output.contains("qbind_consensus_inbound_timeouts_engine_accepted_total 3"));
        assert!(output.contains("qbind_consensus_timeout_certificates_formed_total 4"));
        assert!(output.contains("qbind_consensus_outbound_new_views_sent_total 5"));
        assert!(output.contains("qbind_consensus_inbound_new_views_delivered_total 6"));
        assert!(output.contains("qbind_consensus_inbound_new_views_engine_accepted_total 7"));
        assert!(output.contains("qbind_consensus_view_timeout_advances_total 8"));
        assert!(output.contains("qbind_consensus_view_timeout_decode_failures_total 9"));
        assert!(output.contains("qbind_consensus_view_timeout_engine_rejects_total 10"));
    }

    // ========================================================================
    // ConsensusProgressMetrics tests (T127)
    // ========================================================================

    #[test]
    fn consensus_progress_metrics_new_creates_zero_counters() {
        let metrics = ConsensusProgressMetrics::new();
        assert_eq!(metrics.qcs_formed_total(), 0);
        assert_eq!(metrics.votes_observed_total(), 0);
        assert_eq!(metrics.votes_observed_current_view(), 0);
        assert_eq!(metrics.view_changes_total(), 0);
        assert_eq!(metrics.leader_changes_total(), 0);
        assert_eq!(metrics.qc_formation_latency_count(), 0);
        assert_eq!(metrics.qc_formation_latency_sum_ms(), 0);
    }

    #[test]
    fn consensus_progress_metrics_inc_qcs_formed() {
        let metrics = ConsensusProgressMetrics::new();

        metrics.inc_qcs_formed();
        assert_eq!(metrics.qcs_formed_total(), 1);

        metrics.inc_qcs_formed();
        metrics.inc_qcs_formed();
        assert_eq!(metrics.qcs_formed_total(), 3);
    }

    #[test]
    fn consensus_progress_metrics_inc_votes_observed() {
        let metrics = ConsensusProgressMetrics::new();

        metrics.inc_votes_observed();
        assert_eq!(metrics.votes_observed_total(), 1);

        metrics.inc_votes_observed();
        metrics.inc_votes_observed();
        metrics.inc_votes_observed();
        assert_eq!(metrics.votes_observed_total(), 4);
    }

    #[test]
    fn consensus_progress_metrics_votes_current_view() {
        let metrics = ConsensusProgressMetrics::new();

        // Increment
        metrics.inc_votes_current_view();
        metrics.inc_votes_current_view();
        assert_eq!(metrics.votes_observed_current_view(), 2);

        // Reset
        metrics.reset_votes_current_view();
        assert_eq!(metrics.votes_observed_current_view(), 0);

        // Increment again after reset
        metrics.inc_votes_current_view();
        assert_eq!(metrics.votes_observed_current_view(), 1);
    }

    #[test]
    fn consensus_progress_metrics_view_changes() {
        let metrics = ConsensusProgressMetrics::new();

        metrics.inc_view_changes();
        assert_eq!(metrics.view_changes_total(), 1);

        metrics.inc_view_changes();
        metrics.inc_view_changes();
        assert_eq!(metrics.view_changes_total(), 3);
    }

    #[test]
    fn consensus_progress_metrics_leader_changes() {
        let metrics = ConsensusProgressMetrics::new();

        metrics.inc_leader_changes();
        assert_eq!(metrics.leader_changes_total(), 1);

        metrics.inc_leader_changes();
        assert_eq!(metrics.leader_changes_total(), 2);
    }

    #[test]
    fn consensus_progress_metrics_qc_formation_latency_buckets() {
        let metrics = ConsensusProgressMetrics::new();

        // < 100ms
        metrics.record_qc_formation_latency(Duration::from_millis(50));
        let (b100, b500, b2s, binf) = metrics.qc_formation_latency_buckets();
        assert_eq!(b100, 1, "50ms should be in <100ms bucket");
        assert_eq!(b500, 1, "50ms should be in <500ms bucket");
        assert_eq!(b2s, 1, "50ms should be in <2s bucket");
        assert_eq!(binf, 1, "50ms should be in +Inf bucket");

        // 100-500ms
        metrics.record_qc_formation_latency(Duration::from_millis(200));
        let (b100, b500, b2s, binf) = metrics.qc_formation_latency_buckets();
        assert_eq!(b100, 1, "200ms should NOT be in <100ms bucket");
        assert_eq!(b500, 2, "200ms should be in <500ms bucket");
        assert_eq!(b2s, 2, "200ms should be in <2s bucket");
        assert_eq!(binf, 2, "200ms should be in +Inf bucket");

        // 500-2000ms
        metrics.record_qc_formation_latency(Duration::from_millis(1000));
        let (b100, b500, b2s, binf) = metrics.qc_formation_latency_buckets();
        assert_eq!(b100, 1);
        assert_eq!(b500, 2);
        assert_eq!(b2s, 3);
        assert_eq!(binf, 3);

        // > 2000ms
        metrics.record_qc_formation_latency(Duration::from_millis(3000));
        let (b100, b500, b2s, binf) = metrics.qc_formation_latency_buckets();
        assert_eq!(b100, 1);
        assert_eq!(b500, 2);
        assert_eq!(b2s, 3);
        assert_eq!(binf, 4);

        // Check count and sum
        assert_eq!(metrics.qc_formation_latency_count(), 4);
        assert_eq!(
            metrics.qc_formation_latency_sum_ms(),
            50 + 200 + 1000 + 3000
        );
    }

    #[test]
    fn consensus_progress_metrics_format_output() {
        let metrics = ConsensusProgressMetrics::new();

        metrics.inc_qcs_formed();
        metrics.inc_qcs_formed();
        metrics.inc_votes_observed();
        metrics.inc_votes_observed();
        metrics.inc_votes_observed();
        metrics.inc_votes_current_view();
        metrics.inc_view_changes();
        metrics.inc_leader_changes();
        metrics.record_qc_formation_latency(Duration::from_millis(100));

        let output = metrics.format_metrics();

        assert!(output.contains("# Consensus progress metrics (T127)"));
        assert!(output.contains("qbind_consensus_qcs_formed_total 2"));
        assert!(output.contains("qbind_consensus_votes_observed_total 3"));
        assert!(output.contains("qbind_consensus_votes_observed_current_view 1"));
        assert!(output.contains("qbind_consensus_view_changes_total 1"));
        assert!(output.contains("qbind_consensus_leader_changes_total 1"));
        assert!(output.contains("qbind_consensus_qc_formation_latency_ms_count 1"));
        assert!(output.contains("qbind_consensus_qc_formation_latency_ms_sum 100"));
    }

    #[test]
    fn node_metrics_includes_consensus_progress_metrics() {
        let metrics = NodeMetrics::new();

        metrics.progress().inc_qcs_formed();
        metrics.progress().inc_votes_observed();
        metrics.progress().inc_view_changes();

        let output = metrics.format_metrics();
        assert!(output.contains("# Consensus progress metrics (T127)"));
        assert!(output.contains("qbind_consensus_qcs_formed_total 1"));
        assert!(output.contains("qbind_consensus_votes_observed_total 1"));
        assert!(output.contains("qbind_consensus_view_changes_total 1"));
    }

    #[test]
    fn consensus_progress_metrics_default_impl() {
        let metrics: ConsensusProgressMetrics = Default::default();
        assert_eq!(metrics.qcs_formed_total(), 0);
        assert_eq!(metrics.votes_observed_total(), 0);
    }

    // ========================================================================
    // SignerHealth tests (T214)
    // ========================================================================

    #[test]
    fn signer_health_healthy_when_no_operations() {
        let metrics = NodeMetrics::new();
        // No operations recorded yet
        assert_eq!(
            metrics.signer_health(),
            SignerHealth::Healthy,
            "Signer health should be Healthy when no operations have occurred"
        );
    }

    #[test]
    fn signer_health_healthy_with_only_successes() {
        let metrics = NodeMetrics::new();
        // Record only successful HSM operations
        metrics.hsm().record_sign_success(10);
        metrics.hsm().record_sign_success(12);
        metrics.hsm().record_sign_success(8);

        assert_eq!(
            metrics.signer_health(),
            SignerHealth::Healthy,
            "Signer health should be Healthy with only successful operations"
        );
    }

    #[test]
    fn signer_health_degraded_with_some_errors() {
        let metrics = NodeMetrics::new();
        // Record mostly successes but some errors (< 50% error rate)
        metrics.hsm().record_sign_success(10);
        metrics.hsm().record_sign_success(10);
        metrics.hsm().record_sign_success(10);
        metrics.hsm().record_sign_error_runtime(); // 1 error out of 4 = 25%

        assert_eq!(
            metrics.signer_health(),
            SignerHealth::Degraded,
            "Signer health should be Degraded with error rate < 50%"
        );
    }

    #[test]
    fn signer_health_failed_with_high_error_rate() {
        let metrics = NodeMetrics::new();
        // Record more errors than successes (>= 50% error rate)
        metrics.hsm().record_sign_success(10);
        metrics.hsm().record_sign_error_runtime();
        metrics.hsm().record_sign_error_runtime();

        assert_eq!(
            metrics.signer_health(),
            SignerHealth::Failed,
            "Signer health should be Failed with error rate >= 50%"
        );
    }

    #[test]
    fn signer_health_considers_remote_signer_metrics() {
        let metrics = NodeMetrics::new();
        // Record remote signer requests with some failures
        metrics
            .remote_signer()
            .record_result("proposal", true, 10, None);
        metrics.remote_signer().record_result("vote", true, 8, None);
        metrics
            .remote_signer()
            .record_result("timeout", false, 500, Some("timeout"));

        // 2 successes + 1 failure = 33% error rate -> Degraded
        assert_eq!(
            metrics.signer_health(),
            SignerHealth::Degraded,
            "Signer health should consider remote signer metrics"
        );
    }

    #[test]
    fn signer_health_display_format() {
        assert_eq!(format!("{}", SignerHealth::Healthy), "healthy");
        assert_eq!(format!("{}", SignerHealth::Degraded), "degraded");
        assert_eq!(format!("{}", SignerHealth::Failed), "failed");
    }

    // ========================================================================
    // Run 043: qbind_p2p_pqc_* live /metrics wiring tests
    //
    // These tests prove `NodeMetrics::format_metrics` and
    // `NodeMetrics::format_metrics_with_crypto` (the two formatters reached
    // from the live HTTP `/metrics` endpoint via
    // `metrics_http::format_metrics_output`) include the full
    // `qbind_p2p_pqc_*` family declared on `P2pMetrics::format_metrics`,
    // emit them exactly once, expose zero-valued rejection counters by
    // default, propagate non-zero increments, and do not regress the
    // pre-existing consensus / KEM / timeout-verification surfaces.
    // Observability-only; no protocol or crypto behavior tested here.
    // ========================================================================

    /// Names of every `qbind_p2p_pqc_*` metric emitted by
    /// `P2pMetrics::format_metrics`.
    const RUN_043_PQC_METRIC_NAMES: &[&str] = &[
        "qbind_p2p_pqc_root_mode",
        "qbind_p2p_pqc_roots_configured",
        "qbind_p2p_pqc_cert_verify_accepted_total",
        "qbind_p2p_pqc_cert_verify_rejected_total",
        "qbind_p2p_pqc_cert_rejected_unknown_root_total",
        "qbind_p2p_pqc_cert_rejected_wrong_suite_total",
        "qbind_p2p_pqc_cert_rejected_bad_signature_total",
        "qbind_p2p_pqc_cert_rejected_validator_mismatch_total",
        "qbind_p2p_pqc_cert_rejected_malformed_total",
        "qbind_p2p_pqc_cert_rejected_expired_total",
        // Run 052: leaf-cert revocation enforcement counter.
        "qbind_p2p_pqc_cert_verify_rejected_revoked_total",
    ];

    /// Count occurrences of a token at the start of a line (so that e.g.
    /// `qbind_p2p_pqc_root_mode` is not confused with
    /// `qbind_p2p_pqc_roots_configured`).
    fn run_043_count_metric_lines(output: &str, name: &str) -> usize {
        output
            .lines()
            .filter(|line| {
                let trimmed = line.trim_start();
                // Allow either "name " (value form) or "name{" (labeled form)
                // or exact "name" (no value, never used but safe).
                trimmed.starts_with(&format!("{name} "))
                    || trimmed.starts_with(&format!("{name}{{"))
                    || trimmed == name
            })
            .count()
    }

    #[test]
    fn run_043_node_metrics_format_metrics_includes_pqc_family() {
        let metrics = NodeMetrics::new();
        let output = metrics.format_metrics();
        for name in RUN_043_PQC_METRIC_NAMES {
            assert!(
                output.contains(name),
                "format_metrics() output is missing `{name}` (Run 043 wiring regression)"
            );
        }
    }

    #[test]
    fn run_043_node_metrics_format_metrics_with_crypto_includes_pqc_family() {
        let metrics = NodeMetrics::new();
        let output = metrics.format_metrics_with_crypto(None, None);
        for name in RUN_043_PQC_METRIC_NAMES {
            assert!(
                output.contains(name),
                "format_metrics_with_crypto() output is missing `{name}` (Run 043 wiring regression)"
            );
        }
    }

    #[test]
    fn run_043_pqc_family_emitted_exactly_once_in_format_metrics() {
        let metrics = NodeMetrics::new();
        let output = metrics.format_metrics();
        for name in RUN_043_PQC_METRIC_NAMES {
            let count = run_043_count_metric_lines(&output, name);
            assert_eq!(
                count, 1,
                "metric `{name}` appears {count} times in format_metrics() output \
                 (expected exactly 1; Run 043 must not duplicate emission)"
            );
        }
    }

    #[test]
    fn run_043_pqc_family_emitted_exactly_once_in_format_metrics_with_crypto() {
        // `format_metrics_with_crypto` wraps `format_metrics`; we must still
        // see each name exactly once on the wrapper path.
        let metrics = NodeMetrics::new();
        let output = metrics.format_metrics_with_crypto(None, None);
        for name in RUN_043_PQC_METRIC_NAMES {
            let count = run_043_count_metric_lines(&output, name);
            assert_eq!(
                count, 1,
                "metric `{name}` appears {count} times in \
                 format_metrics_with_crypto() output \
                 (expected exactly 1; Run 043 must not duplicate emission)"
            );
        }
    }

    #[test]
    fn run_043_zero_valued_pqc_rejection_counters_visible_by_default() {
        // Existing P2pMetrics::format_metrics emits zero-valued counters at
        // construction time. The wiring must preserve that style so operators
        // can alarm on `== 0`.
        let metrics = NodeMetrics::new();
        let output = metrics.format_metrics();
        assert!(output.contains("qbind_p2p_pqc_cert_verify_accepted_total 0"));
        assert!(output.contains("qbind_p2p_pqc_cert_verify_rejected_total 0"));
        assert!(output.contains("qbind_p2p_pqc_cert_rejected_unknown_root_total 0"));
        assert!(output.contains("qbind_p2p_pqc_cert_rejected_wrong_suite_total 0"));
        assert!(output.contains("qbind_p2p_pqc_cert_rejected_bad_signature_total 0"));
        assert!(output.contains("qbind_p2p_pqc_cert_rejected_validator_mismatch_total 0"));
        assert!(output.contains("qbind_p2p_pqc_cert_rejected_malformed_total 0"));
        assert!(output.contains("qbind_p2p_pqc_cert_rejected_expired_total 0"));
        assert!(output.contains("qbind_p2p_pqc_cert_verify_rejected_revoked_total 0"));
        // Default mode (test-grade DummySig) reports 0 for the gauge.
        assert!(output.contains("qbind_p2p_pqc_root_mode 0"));
        assert!(output.contains("qbind_p2p_pqc_roots_configured 0"));
    }

    #[test]
    fn run_043_non_zero_pqc_counters_propagate_through_node_formatter() {
        let metrics = NodeMetrics::new();
        // Simulate a positive pqc-static-root smoke: mode=1, two configured
        // roots, three accepted cert verifications.
        metrics.p2p().set_pqc_root_mode(1);
        metrics.p2p().set_pqc_roots_configured(2);
        metrics.p2p().inc_pqc_cert_verify_accepted();
        metrics.p2p().inc_pqc_cert_verify_accepted();
        metrics.p2p().inc_pqc_cert_verify_accepted();
        // Simulate one of each per-reason rejection. The aggregate
        // `cert_verify_rejected_total` counter is bumped by each per-reason
        // inc_*, matching the Run 037 contract documented in
        // contradiction.md.
        metrics.p2p().inc_pqc_cert_verify_rejected_unknown_root();
        metrics.p2p().inc_pqc_cert_verify_rejected_wrong_suite();
        metrics.p2p().inc_pqc_cert_verify_rejected_bad_signature();
        metrics
            .p2p()
            .inc_pqc_cert_verify_rejected_validator_mismatch();
        metrics.p2p().inc_pqc_cert_verify_rejected_malformed();
        metrics.p2p().inc_pqc_cert_verify_rejected_expired();
        // Run 052: also bump the leaf-revocation rejection counter.
        metrics.p2p().inc_pqc_cert_verify_rejected_revoked();

        let output = metrics.format_metrics();

        assert!(output.contains("qbind_p2p_pqc_root_mode 1"));
        assert!(output.contains("qbind_p2p_pqc_roots_configured 2"));
        assert!(output.contains("qbind_p2p_pqc_cert_verify_accepted_total 3"));
        // Aggregate is one higher than pre-Run-052 because the
        // revoked sub-counter also bumps the aggregate.
        assert!(output.contains("qbind_p2p_pqc_cert_verify_rejected_total 7"));
        assert!(output.contains("qbind_p2p_pqc_cert_rejected_unknown_root_total 1"));
        assert!(output.contains("qbind_p2p_pqc_cert_rejected_wrong_suite_total 1"));
        assert!(output.contains("qbind_p2p_pqc_cert_rejected_bad_signature_total 1"));
        assert!(output.contains("qbind_p2p_pqc_cert_rejected_validator_mismatch_total 1"));
        assert!(output.contains("qbind_p2p_pqc_cert_rejected_malformed_total 1"));
        assert!(output.contains("qbind_p2p_pqc_cert_rejected_expired_total 1"));
        assert!(output.contains("qbind_p2p_pqc_cert_verify_rejected_revoked_total 1"));

        // Also visible on the crypto-wrapper formatter.
        let output2 = metrics.format_metrics_with_crypto(None, None);
        assert!(output2.contains("qbind_p2p_pqc_cert_verify_accepted_total 3"));
        assert!(output2.contains("qbind_p2p_pqc_cert_verify_rejected_total 7"));
    }

    #[test]
    fn run_043_pqc_wiring_does_not_regress_existing_metric_surfaces() {
        // Same fixture as `node_metrics_format_produces_valid_output`,
        // extended with checks on timeout-verification, consensus_net_*, and
        // KEM metric surfaces to prove Run 043 wiring is additive only.
        let metrics = NodeMetrics::new();
        metrics.network().inc_inbound_vote();
        metrics.network().inc_inbound_proposal();
        metrics.runtime().inc_events_tick();
        metrics
            .spawn_blocking()
            .record_blocking_duration(Duration::from_micros(500));

        let output = metrics.format_metrics();

        // Pre-existing consensus_net_* surface.
        assert!(output.contains("consensus_net_inbound_total{kind=\"vote\"} 1"));
        assert!(output.contains("consensus_net_inbound_total{kind=\"proposal\"} 1"));
        assert!(output.contains("consensus_events_total{kind=\"tick\"} 1"));
        assert!(output.contains("consensus_net_spawn_blocking_total 1"));

        // Run 031–033 timeout-verification activation surface still present.
        assert!(output.contains("qbind_timeout_verification_active"));
        assert!(output.contains("qbind_timeout_verification_signer_loaded"));
        assert!(output.contains("qbind_timeout_verification_key_provider_loaded"));
        assert!(output.contains("qbind_timeout_verification_validator_count"));

        // KEM operation metrics surface still present.
        assert!(output.contains("qbind_net_kem_encaps_total"));
        assert!(output.contains("qbind_net_kem_decaps_total"));

        // And the Run 043 newly-wired PQC surface is present.
        assert!(output.contains("qbind_p2p_pqc_root_mode"));
    }

    #[test]
    fn run_043_pqc_section_header_emitted_once() {
        // The `P2pMetrics::format_metrics` output begins with the
        // `# P2P transport metrics (T172)` section header. Run 043 wiring
        // must not duplicate it.
        let metrics = NodeMetrics::new();
        let output = metrics.format_metrics();
        let header_count = output.matches("# P2P transport metrics (T172)").count();
        assert_eq!(
            header_count, 1,
            "`# P2P transport metrics (T172)` header must appear exactly once \
             in NodeMetrics::format_metrics output (got {header_count})"
        );

        let output2 = metrics.format_metrics_with_crypto(None, None);
        let header_count2 = output2.matches("# P2P transport metrics (T172)").count();
        assert_eq!(
            header_count2, 1,
            "`# P2P transport metrics (T172)` header must appear exactly once \
             in NodeMetrics::format_metrics_with_crypto output (got {header_count2})"
        );
    }

    // ----------------------------------------------------------------
    // Run 051: signed-bundle metrics — counters move only on real
    // events, and no duplicate metric family is emitted.
    // ----------------------------------------------------------------

    #[test]
    fn pqc_trust_bundle_signature_metrics_start_at_zero_and_increment_atomically() {
        let p = P2pMetrics::new();
        assert_eq!(p.pqc_trust_bundle_signature_verified_total(), 0);
        assert_eq!(p.pqc_trust_bundle_signature_rejected_total(), 0);
        assert_eq!(p.pqc_trust_bundle_signing_keys_configured(), 0);

        p.inc_pqc_trust_bundle_signature_verified();
        assert_eq!(p.pqc_trust_bundle_signature_verified_total(), 1);
        assert_eq!(p.pqc_trust_bundle_signature_rejected_total(), 0);

        p.inc_pqc_trust_bundle_signature_rejected();
        p.inc_pqc_trust_bundle_signature_rejected();
        assert_eq!(p.pqc_trust_bundle_signature_rejected_total(), 2);

        p.set_pqc_trust_bundle_signing_keys_configured(3);
        assert_eq!(p.pqc_trust_bundle_signing_keys_configured(), 3);
    }

    #[test]
    fn pqc_trust_bundle_signature_metrics_render_once_in_format_metrics() {
        let metrics = NodeMetrics::new();
        let p = metrics.p2p();
        p.inc_pqc_trust_bundle_signature_verified();
        p.set_pqc_trust_bundle_signing_keys_configured(1);
        let out = metrics.format_metrics_with_crypto(None, None);
        assert_eq!(
            out.matches("qbind_p2p_pqc_trust_bundle_signature_verified_total ")
                .count(),
            1,
            "verified counter line must appear exactly once"
        );
        assert_eq!(
            out.matches("qbind_p2p_pqc_trust_bundle_signature_rejected_total ")
                .count(),
            1,
            "rejected counter line must appear exactly once"
        );
        assert_eq!(
            out.matches("qbind_p2p_pqc_trust_bundle_signing_keys_configured ")
                .count(),
            1,
            "signing-keys-configured gauge line must appear exactly once"
        );
        assert!(
            out.contains("qbind_p2p_pqc_trust_bundle_signature_verified_total 1"),
            "verified counter should reflect the single inc; got:\n{}",
            out
        );
        assert!(
            out.contains("qbind_p2p_pqc_trust_bundle_signature_rejected_total 0"),
            "rejected counter should stay at 0 when only verified was incremented; got:\n{}",
            out
        );
        assert!(
            out.contains("qbind_p2p_pqc_trust_bundle_signing_keys_configured 1"),
            "configured-keys gauge should reflect the set; got:\n{}",
            out
        );
        // Existing Run 050 metrics must still be present.
        assert!(out.contains("qbind_p2p_pqc_trust_bundle_loaded "));
        assert!(out.contains("qbind_p2p_pqc_trust_bundle_active_roots "));
        assert!(out.contains("qbind_p2p_pqc_trust_bundle_revoked_roots "));
        assert!(out.contains("qbind_p2p_pqc_trust_bundle_sequence "));
    }

    // ----------------------------------------------------------------
    // Run 055: sequence anti-rollback persistence metrics — counters
    // move only on real events, the gauge reflects persisted state,
    // and no duplicate metric family is emitted.
    // ----------------------------------------------------------------

    #[test]
    fn pqc_trust_bundle_sequence_metrics_start_at_zero_and_increment_atomically() {
        let p = P2pMetrics::new();
        assert_eq!(p.pqc_trust_bundle_sequence_highest(), 0);
        assert_eq!(p.pqc_trust_bundle_sequence_rollback_rejected_total(), 0);
        assert_eq!(
            p.pqc_trust_bundle_sequence_equal_fingerprint_mismatch_total(),
            0
        );
        assert_eq!(p.pqc_trust_bundle_sequence_persist_failures_total(), 0);

        p.set_pqc_trust_bundle_sequence_highest(7);
        assert_eq!(p.pqc_trust_bundle_sequence_highest(), 7);

        p.inc_pqc_trust_bundle_sequence_rollback_rejected();
        p.inc_pqc_trust_bundle_sequence_rollback_rejected();
        assert_eq!(p.pqc_trust_bundle_sequence_rollback_rejected_total(), 2);

        p.inc_pqc_trust_bundle_sequence_equal_fingerprint_mismatch();
        assert_eq!(
            p.pqc_trust_bundle_sequence_equal_fingerprint_mismatch_total(),
            1
        );

        p.inc_pqc_trust_bundle_sequence_persist_failures();
        assert_eq!(p.pqc_trust_bundle_sequence_persist_failures_total(), 1);
    }

    #[test]
    fn pqc_trust_bundle_sequence_metrics_render_once_in_format_metrics() {
        let p = P2pMetrics::new();
        p.set_pqc_trust_bundle_sequence_highest(3);
        p.inc_pqc_trust_bundle_sequence_rollback_rejected();
        let out = p.format_metrics();
        for name in [
            "qbind_p2p_pqc_trust_bundle_sequence_highest ",
            "qbind_p2p_pqc_trust_bundle_sequence_rollback_rejected_total ",
            "qbind_p2p_pqc_trust_bundle_sequence_equal_fingerprint_mismatch_total ",
            "qbind_p2p_pqc_trust_bundle_sequence_persist_failures_total ",
        ] {
            let n = out.matches(name).count();
            assert_eq!(
                n, 1,
                "metric {} must appear exactly once in P2pMetrics::format_metrics output (got {})\n--- output ---\n{}",
                name, n, out
            );
        }
        assert!(out.contains("qbind_p2p_pqc_trust_bundle_sequence_highest 3"));
        assert!(
            out.contains("qbind_p2p_pqc_trust_bundle_sequence_rollback_rejected_total 1")
        );
        assert!(out.contains(
            "qbind_p2p_pqc_trust_bundle_sequence_equal_fingerprint_mismatch_total 0"
        ));
        assert!(
            out.contains("qbind_p2p_pqc_trust_bundle_sequence_persist_failures_total 0")
        );
        // Existing Run 050/051 metrics still present (no displacement).
        assert!(out.contains("qbind_p2p_pqc_trust_bundle_sequence "));
        assert!(out.contains("qbind_p2p_pqc_trust_bundle_signature_verified_total "));
    }

    // Run 057: activation epoch/height gating metrics. Start at 0,
    // increment / set atomically, render exactly once in the body of
    // `P2pMetrics::format_metrics` (asserted alongside).
    #[test]
    fn pqc_trust_bundle_activation_metrics_start_at_zero_and_increment_atomically() {
        let p = P2pMetrics::new();
        assert_eq!(p.pqc_trust_bundle_activation_height_required(), 0);
        assert_eq!(p.pqc_trust_bundle_activation_height_current(), 0);
        assert_eq!(p.pqc_trust_bundle_activation_epoch_required(), 0);
        assert_eq!(p.pqc_trust_bundle_activation_epoch_current(), 0);
        assert_eq!(p.pqc_trust_bundle_activation_rejected_total(), 0);

        p.set_pqc_trust_bundle_activation_height_required(123);
        p.set_pqc_trust_bundle_activation_height_current(99);
        p.set_pqc_trust_bundle_activation_epoch_required(7);
        p.set_pqc_trust_bundle_activation_epoch_current(0);
        assert_eq!(p.pqc_trust_bundle_activation_height_required(), 123);
        assert_eq!(p.pqc_trust_bundle_activation_height_current(), 99);
        assert_eq!(p.pqc_trust_bundle_activation_epoch_required(), 7);
        assert_eq!(p.pqc_trust_bundle_activation_epoch_current(), 0);

        p.inc_pqc_trust_bundle_activation_rejected();
        p.inc_pqc_trust_bundle_activation_rejected();
        assert_eq!(p.pqc_trust_bundle_activation_rejected_total(), 2);
    }

    #[test]
    fn pqc_trust_bundle_activation_metrics_render_once_in_format_metrics() {
        let p = P2pMetrics::new();
        p.set_pqc_trust_bundle_activation_height_required(100);
        p.set_pqc_trust_bundle_activation_height_current(99);
        p.inc_pqc_trust_bundle_activation_rejected();
        let out = p.format_metrics();
        for name in [
            "qbind_p2p_pqc_trust_bundle_activation_height_required ",
            "qbind_p2p_pqc_trust_bundle_activation_height_current ",
            "qbind_p2p_pqc_trust_bundle_activation_epoch_required ",
            "qbind_p2p_pqc_trust_bundle_activation_epoch_current ",
            "qbind_p2p_pqc_trust_bundle_activation_rejected_total ",
        ] {
            let n = out.matches(name).count();
            assert_eq!(
                n, 1,
                "metric {} must appear exactly once in P2pMetrics::format_metrics (got {})\n--- output ---\n{}",
                name, n, out
            );
        }
        assert!(out.contains("qbind_p2p_pqc_trust_bundle_activation_height_required 100"));
        assert!(out.contains("qbind_p2p_pqc_trust_bundle_activation_height_current 99"));
        assert!(out.contains("qbind_p2p_pqc_trust_bundle_activation_rejected_total 1"));
        // Existing Run 050/051/055 metrics still present (no displacement).
        assert!(out.contains("qbind_p2p_pqc_trust_bundle_sequence_highest "));
        assert!(out.contains("qbind_p2p_pqc_trust_bundle_sequence "));
        assert!(out.contains("qbind_p2p_pqc_trust_bundle_signature_verified_total "));
    }

    // ------------------------------------------------------------------
    // Run 072 — P2P session-eviction hook metrics.
    // ------------------------------------------------------------------

    #[test]
    fn session_eviction_metrics_start_at_zero_and_record_outcome_atomically() {
        let p = P2pMetrics::new();
        assert_eq!(p.session_eviction_attempt_total(), 0);
        assert_eq!(p.session_eviction_success_total(), 0);
        assert_eq!(p.session_eviction_failure_total(), 0);
        assert_eq!(p.session_eviction_sessions_evicted_total(), 0);

        // Full-success call: attempt +1, success +1, evicted +N.
        p.record_session_eviction(3, 0, true);
        assert_eq!(p.session_eviction_attempt_total(), 1);
        assert_eq!(p.session_eviction_success_total(), 1);
        assert_eq!(p.session_eviction_failure_total(), 0);
        assert_eq!(p.session_eviction_sessions_evicted_total(), 3);

        // Partial failure: attempt +1, failure +1, evicted += partial count.
        p.record_session_eviction(2, 1, false);
        assert_eq!(p.session_eviction_attempt_total(), 2);
        assert_eq!(p.session_eviction_success_total(), 1);
        assert_eq!(p.session_eviction_failure_total(), 1);
        assert_eq!(p.session_eviction_sessions_evicted_total(), 5);

        // Empty call (no sessions, full success): attempt +1,
        // success +1, no change to evicted counter.
        p.record_session_eviction(0, 0, true);
        assert_eq!(p.session_eviction_attempt_total(), 3);
        assert_eq!(p.session_eviction_success_total(), 2);
        assert_eq!(p.session_eviction_failure_total(), 1);
        assert_eq!(p.session_eviction_sessions_evicted_total(), 5);

        // Hard error (unsupported runtime): attempt +1, failure +1,
        // no change to evicted counter.
        p.record_session_eviction(0, 0, false);
        assert_eq!(p.session_eviction_attempt_total(), 4);
        assert_eq!(p.session_eviction_success_total(), 2);
        assert_eq!(p.session_eviction_failure_total(), 2);
        assert_eq!(p.session_eviction_sessions_evicted_total(), 5);
    }

    #[test]
    fn session_eviction_metrics_render_once_in_format_metrics() {
        let p = P2pMetrics::new();
        p.record_session_eviction(4, 0, true);
        let out = p.format_metrics();
        for name in [
            "qbind_p2p_session_eviction_attempt_total ",
            "qbind_p2p_session_eviction_success_total ",
            "qbind_p2p_session_eviction_failure_total ",
            "qbind_p2p_session_eviction_sessions_evicted_total ",
        ] {
            let n = out.matches(name).count();
            assert_eq!(
                n, 1,
                "Run 072 metric {} must appear exactly once in P2pMetrics::format_metrics (got {})",
                name, n
            );
        }
        assert!(out.contains("qbind_p2p_session_eviction_attempt_total 1"));
        assert!(out.contains("qbind_p2p_session_eviction_success_total 1"));
        assert!(out.contains("qbind_p2p_session_eviction_failure_total 0"));
        assert!(out.contains("qbind_p2p_session_eviction_sessions_evicted_total 4"));
        // Run 050/051/055/057 metrics still present (no displacement).
        assert!(out.contains("qbind_p2p_pqc_trust_bundle_sequence_highest "));
        assert!(out.contains("qbind_p2p_pqc_trust_bundle_activation_rejected_total "));
    }

    // ------------------------------------------------------------------
    // Run 074 — long-running local operator-triggered live trust-bundle
    // reload-apply trigger metrics.
    // ------------------------------------------------------------------

    #[test]
    fn live_reload_metrics_start_at_zero_and_record_outcomes_atomically() {
        let p = P2pMetrics::new();
        assert_eq!(p.live_reload_trigger_total(), 0);
        assert_eq!(p.live_reload_apply_success_total(), 0);
        assert_eq!(p.live_reload_apply_failure_total(), 0);
        assert_eq!(p.live_reload_already_in_progress_total(), 0);
        assert_eq!(p.live_reload_sessions_evicted_total(), 0);
        assert_eq!(p.live_reload_last_applied_sequence(), 0);

        // Trigger accepted → successful apply with 3 evictions and
        // new sequence=7.
        p.record_live_reload_trigger();
        p.record_live_reload_apply_success(3, 7);
        assert_eq!(p.live_reload_trigger_total(), 1);
        assert_eq!(p.live_reload_apply_success_total(), 1);
        assert_eq!(p.live_reload_apply_failure_total(), 0);
        assert_eq!(p.live_reload_already_in_progress_total(), 0);
        assert_eq!(p.live_reload_sessions_evicted_total(), 3);
        assert_eq!(p.live_reload_last_applied_sequence(), 7);

        // Trigger received → already-in-progress rejection (trigger
        // counter ALSO bumps; this is the truthful "operator sent
        // a signal" counter regardless of guard outcome).
        p.record_live_reload_trigger();
        p.record_live_reload_already_in_progress();
        assert_eq!(p.live_reload_trigger_total(), 2);
        assert_eq!(p.live_reload_already_in_progress_total(), 1);
        // Apply counters unchanged.
        assert_eq!(p.live_reload_apply_success_total(), 1);
        assert_eq!(p.live_reload_apply_failure_total(), 0);

        // Trigger accepted → apply failure (validation, swap,
        // eviction, or commit). last_applied_sequence does NOT
        // advance on failure; sessions-evicted does NOT advance on
        // failure.
        p.record_live_reload_trigger();
        p.record_live_reload_apply_failure();
        assert_eq!(p.live_reload_trigger_total(), 3);
        assert_eq!(p.live_reload_apply_success_total(), 1);
        assert_eq!(p.live_reload_apply_failure_total(), 1);
        assert_eq!(p.live_reload_sessions_evicted_total(), 3);
        assert_eq!(p.live_reload_last_applied_sequence(), 7);

        // Subsequent successful apply with no live sessions still
        // advances the sequence gauge truthfully and does NOT touch
        // sessions-evicted (evicted=0).
        p.record_live_reload_trigger();
        p.record_live_reload_apply_success(0, 9);
        assert_eq!(p.live_reload_trigger_total(), 4);
        assert_eq!(p.live_reload_apply_success_total(), 2);
        assert_eq!(p.live_reload_sessions_evicted_total(), 3);
        assert_eq!(p.live_reload_last_applied_sequence(), 9);
    }

    #[test]
    fn live_reload_metrics_render_once_in_format_metrics() {
        let p = P2pMetrics::new();
        p.record_live_reload_trigger();
        p.record_live_reload_apply_success(5, 12);
        let out = p.format_metrics();
        for name in [
            "qbind_p2p_trust_bundle_live_reload_trigger_total ",
            "qbind_p2p_trust_bundle_live_reload_apply_success_total ",
            "qbind_p2p_trust_bundle_live_reload_apply_failure_total ",
            "qbind_p2p_trust_bundle_live_reload_already_in_progress_total ",
            "qbind_p2p_trust_bundle_live_reload_sessions_evicted_total ",
            "qbind_p2p_trust_bundle_live_reload_last_applied_sequence ",
        ] {
            let n = out.matches(name).count();
            assert_eq!(
                n, 1,
                "Run 074 metric {} must appear exactly once in P2pMetrics::format_metrics (got {})",
                name, n
            );
        }
        assert!(out.contains("qbind_p2p_trust_bundle_live_reload_trigger_total 1"));
        assert!(out.contains("qbind_p2p_trust_bundle_live_reload_apply_success_total 1"));
        assert!(out.contains("qbind_p2p_trust_bundle_live_reload_apply_failure_total 0"));
        assert!(out.contains("qbind_p2p_trust_bundle_live_reload_already_in_progress_total 0"));
        assert!(out.contains("qbind_p2p_trust_bundle_live_reload_sessions_evicted_total 5"));
        assert!(out.contains("qbind_p2p_trust_bundle_live_reload_last_applied_sequence 12"));
        // Run 050/051/055/072 metrics still present (no displacement).
        assert!(out.contains("qbind_p2p_pqc_trust_bundle_sequence_highest "));
        assert!(out.contains("qbind_p2p_session_eviction_attempt_total "));
    }

    // ------------------------------------------------------------------
    // Run 076 — disabled-by-default peer/gossiped trust-bundle
    // candidate validation boundary metrics.
    // ------------------------------------------------------------------

    #[test]
    fn peer_candidate_metrics_start_at_zero_and_record_outcomes_atomically() {
        let p = P2pMetrics::new();
        assert_eq!(p.peer_candidate_received_total(), 0);
        assert_eq!(p.peer_candidate_validated_total(), 0);
        assert_eq!(p.peer_candidate_rejected_total(), 0);
        assert_eq!(p.peer_candidate_dropped_oversize_total(), 0);
        assert_eq!(p.peer_candidate_rate_limited_total(), 0);
        assert_eq!(p.peer_candidate_duplicate_total(), 0);
        assert_eq!(p.peer_candidate_disabled_total(), 0);

        // Disabled-by-default outcome bumps received+disabled only;
        // every other counter remains zero.
        p.record_peer_candidate_received();
        p.record_peer_candidate_disabled();
        assert_eq!(p.peer_candidate_received_total(), 1);
        assert_eq!(p.peer_candidate_disabled_total(), 1);
        assert_eq!(p.peer_candidate_validated_total(), 0);
        assert_eq!(p.peer_candidate_rejected_total(), 0);
        assert_eq!(p.peer_candidate_dropped_oversize_total(), 0);
        assert_eq!(p.peer_candidate_rate_limited_total(), 0);
        assert_eq!(p.peer_candidate_duplicate_total(), 0);

        // Oversize: received +1, oversize +1, no apply / validate.
        p.record_peer_candidate_received();
        p.record_peer_candidate_dropped_oversize();
        assert_eq!(p.peer_candidate_received_total(), 2);
        assert_eq!(p.peer_candidate_dropped_oversize_total(), 1);

        // Rate-limited: received +1, rate_limited +1.
        p.record_peer_candidate_received();
        p.record_peer_candidate_rate_limited();
        assert_eq!(p.peer_candidate_received_total(), 3);
        assert_eq!(p.peer_candidate_rate_limited_total(), 1);

        // Duplicate: received +1, duplicate +1.
        p.record_peer_candidate_received();
        p.record_peer_candidate_duplicate();
        assert_eq!(p.peer_candidate_received_total(), 4);
        assert_eq!(p.peer_candidate_duplicate_total(), 1);

        // Validated: received +1, validated +1. NOT applied.
        p.record_peer_candidate_received();
        p.record_peer_candidate_validated();
        assert_eq!(p.peer_candidate_received_total(), 5);
        assert_eq!(p.peer_candidate_validated_total(), 1);

        // Rejected: received +1, rejected +1.
        p.record_peer_candidate_received();
        p.record_peer_candidate_rejected();
        assert_eq!(p.peer_candidate_received_total(), 6);
        assert_eq!(p.peer_candidate_rejected_total(), 1);

        // Apply-related counters (Run 074) MUST be untouched by any
        // Run 076 outcome — peer-candidate path never applies.
        assert_eq!(p.live_reload_apply_success_total(), 0);
        assert_eq!(p.live_reload_apply_failure_total(), 0);
        assert_eq!(p.live_reload_sessions_evicted_total(), 0);
        assert_eq!(p.live_reload_last_applied_sequence(), 0);
    }

    #[test]
    fn peer_candidate_metrics_render_once_in_format_metrics() {
        let p = P2pMetrics::new();
        p.record_peer_candidate_received();
        p.record_peer_candidate_validated();
        p.record_peer_candidate_received();
        p.record_peer_candidate_rejected();
        p.record_peer_candidate_received();
        p.record_peer_candidate_dropped_oversize();
        p.record_peer_candidate_received();
        p.record_peer_candidate_rate_limited();
        p.record_peer_candidate_received();
        p.record_peer_candidate_duplicate();
        p.record_peer_candidate_received();
        p.record_peer_candidate_disabled();
        let out = p.format_metrics();
        for name in [
            "qbind_p2p_pqc_trust_bundle_peer_candidate_received_total ",
            "qbind_p2p_pqc_trust_bundle_peer_candidate_validated_total ",
            "qbind_p2p_pqc_trust_bundle_peer_candidate_rejected_total ",
            "qbind_p2p_pqc_trust_bundle_peer_candidate_dropped_oversize_total ",
            "qbind_p2p_pqc_trust_bundle_peer_candidate_rate_limited_total ",
            "qbind_p2p_pqc_trust_bundle_peer_candidate_duplicate_total ",
            "qbind_p2p_pqc_trust_bundle_peer_candidate_disabled_total ",
        ] {
            let n = out.matches(name).count();
            assert_eq!(
                n, 1,
                "Run 076 metric {} must appear exactly once in format_metrics (got {})",
                name, n
            );
        }
        // `_applied_total` MUST NOT exist on the peer-candidate path
        // — peer-supplied candidates are never applied by Run 076.
        assert!(
            !out.contains("qbind_p2p_pqc_trust_bundle_peer_candidate_applied_total"),
            "Run 076 must NOT emit a peer-candidate _applied_total family"
        );
        assert!(out.contains("qbind_p2p_pqc_trust_bundle_peer_candidate_received_total 6"));
        assert!(out.contains("qbind_p2p_pqc_trust_bundle_peer_candidate_validated_total 1"));
        assert!(out.contains("qbind_p2p_pqc_trust_bundle_peer_candidate_rejected_total 1"));
        assert!(out.contains("qbind_p2p_pqc_trust_bundle_peer_candidate_dropped_oversize_total 1"));
        assert!(out.contains("qbind_p2p_pqc_trust_bundle_peer_candidate_rate_limited_total 1"));
        assert!(out.contains("qbind_p2p_pqc_trust_bundle_peer_candidate_duplicate_total 1"));
        assert!(out.contains("qbind_p2p_pqc_trust_bundle_peer_candidate_disabled_total 1"));
        // Existing Run 050/051/055/072/074 metrics still present.
        assert!(out.contains("qbind_p2p_pqc_trust_bundle_sequence_highest "));
        assert!(out.contains("qbind_p2p_session_eviction_attempt_total "));
        assert!(out.contains("qbind_p2p_trust_bundle_live_reload_trigger_total "));
    }

    // ------------------------------------------------------------------
    // Run 080 — disabled-by-default SEND-side peer-candidate wire
    // publisher metrics.
    // ------------------------------------------------------------------

    #[test]
    fn peer_candidate_send_metrics_start_at_zero_and_record_outcomes_atomically() {
        let p = P2pMetrics::new();
        assert_eq!(p.peer_candidate_sent_total(), 0);
        assert_eq!(p.peer_candidate_send_failure_total(), 0);
        assert_eq!(p.peer_candidate_send_no_peer_total(), 0);
        assert_eq!(p.peer_candidate_send_oversize_total(), 0);

        // Sent: +1 per per-peer successful enqueue.
        p.record_peer_candidate_sent();
        p.record_peer_candidate_sent();
        assert_eq!(p.peer_candidate_sent_total(), 2);

        // Send failure: +1 per per-peer enqueue failure (queue full,
        // peer dropped, channel closed).
        p.record_peer_candidate_send_failure();
        assert_eq!(p.peer_candidate_send_failure_total(), 1);

        // No-peer: +1 per publish_once with zero authenticated peers
        // within bounded timeout.
        p.record_peer_candidate_send_no_peer();
        assert_eq!(p.peer_candidate_send_no_peer_total(), 1);

        // Oversize: +1 per publish_once refusal BEFORE any peer
        // enqueue.
        p.record_peer_candidate_send_oversize();
        assert_eq!(p.peer_candidate_send_oversize_total(), 1);

        // Run 080 must NOT bump receive-side or apply-side counters
        // by construction.
        assert_eq!(p.peer_candidate_received_total(), 0);
        assert_eq!(p.peer_candidate_validated_total(), 0);
        assert_eq!(p.peer_candidate_rejected_total(), 0);
        assert_eq!(p.live_reload_apply_success_total(), 0);
        assert_eq!(p.live_reload_apply_failure_total(), 0);
        assert_eq!(p.live_reload_sessions_evicted_total(), 0);
        assert_eq!(p.live_reload_last_applied_sequence(), 0);
        assert_eq!(p.session_eviction_attempt_total(), 0);
    }

    #[test]
    fn peer_candidate_send_metrics_render_once_in_format_metrics() {
        let p = P2pMetrics::new();
        p.record_peer_candidate_sent();
        p.record_peer_candidate_send_failure();
        p.record_peer_candidate_send_no_peer();
        p.record_peer_candidate_send_oversize();
        let out = p.format_metrics();
        for name in [
            "qbind_p2p_pqc_trust_bundle_peer_candidate_sent_total ",
            "qbind_p2p_pqc_trust_bundle_peer_candidate_send_failure_total ",
            "qbind_p2p_pqc_trust_bundle_peer_candidate_send_no_peer_total ",
            "qbind_p2p_pqc_trust_bundle_peer_candidate_send_oversize_total ",
        ] {
            let n = out.matches(name).count();
            assert_eq!(
                n, 1,
                "Run 080 send metric {} must appear exactly once in format_metrics (got {})",
                name, n
            );
        }
        // INTENTIONALLY NO `_applied_total` family on the send
        // surface — a sender that emits a frame does NOT imply the
        // peer applied it, NOR does it imply the local node applied
        // it.
        assert!(
            !out.contains("qbind_p2p_pqc_trust_bundle_peer_candidate_send_applied_total"),
            "Run 080 must NOT emit a peer-candidate send _applied_total family"
        );
        // INTENTIONALLY NO `peer_candidate_wire_*` family — the
        // Run 080 surface reuses the seven Run 076 receive-side
        // counters and the four Run 080 send-side counters only.
        assert!(
            !out.contains("qbind_p2p_pqc_trust_bundle_peer_candidate_wire_"),
            "Run 080 must NOT introduce a peer_candidate_wire_* metric family"
        );
        assert!(out.contains("qbind_p2p_pqc_trust_bundle_peer_candidate_sent_total 1"));
        assert!(
            out.contains("qbind_p2p_pqc_trust_bundle_peer_candidate_send_failure_total 1")
        );
        assert!(
            out.contains("qbind_p2p_pqc_trust_bundle_peer_candidate_send_no_peer_total 1")
        );
        assert!(
            out.contains("qbind_p2p_pqc_trust_bundle_peer_candidate_send_oversize_total 1")
        );
        // Pre-Run-080 receive-side and pre-existing families still
        // render exactly once each.
        assert!(out.contains("qbind_p2p_pqc_trust_bundle_peer_candidate_received_total "));
        assert!(out.contains("qbind_p2p_pqc_trust_bundle_peer_candidate_disabled_total "));
        assert!(out.contains("qbind_p2p_pqc_trust_bundle_sequence_highest "));
    }
}