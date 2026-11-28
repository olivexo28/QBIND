//! BlockStore: A local store for block proposals keyed by block_id.
//!
//! This module provides `BlockStore`, an in-memory storage layer that:
//! - Stores `BlockProposal` objects keyed by their computed `block_id`
//! - Computes `block_id` using the same deterministic derivation as `BasicHotStuffEngine`
//! - Allows retrieval of stored proposals by `block_id`
//!
//! # Design Notes
//!
//! The `BlockStore` uses `derive_block_id_from_header()` to compute block IDs from
//! proposal header fields. This ensures consistency with the consensus layer's
//! block ID derivation.
//!
//! ## Arc<BlockProposal> Sharing
//!
//! Block proposals are stored as `Arc<BlockProposal>` (aliased as `SharedProposal`)
//! to allow zero-copy sharing with other components like the ledger and commit index.
//! This avoids expensive clones of potentially large proposal payloads.
//!
//! ## Limitations (Current Implementation)
//!
//! - **In-memory only**: No disk persistence; all data is lost on restart
//! - **No pruning**: Proposals are never removed; memory grows unbounded
//! - **Local proposals only**: Currently only stores locally broadcast proposals
//! - **No verification**: Proposals are stored without cryptographic verification
//!
//! # Usage
//!
//! ```ignore
//! use qbind_node::block_store::BlockStore;
//! use qbind_wire::consensus::BlockProposal;
//!
//! let mut store = BlockStore::new();
//!
//! // Store a proposal
//! let proposal: BlockProposal = /* ... */;
//! let block_id = store.store_proposal(&proposal);
//!
//! // Retrieve it later
//! let retrieved = store.get(&block_id);
//! assert!(retrieved.is_some());
//! ```

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use qbind_consensus::ids::ValidatorId;
use qbind_wire::consensus::BlockProposal;

// ============================================================================
// SharedProposal type alias
// ============================================================================

/// A shared reference to a `BlockProposal`.
///
/// Using `Arc<BlockProposal>` allows zero-copy sharing of proposals between
/// the block store, commit index, and ledger components.
pub type SharedProposal = Arc<BlockProposal>;

// ============================================================================
// BlockStoreError
// ============================================================================

/// Error type for `BlockStore` operations.
#[derive(Debug, Clone)]
pub enum BlockStoreError {
    /// Attempt to insert a different proposal for the same block_id.
    ///
    /// This indicates a serious consistency error: the same block_id should
    /// always map to an identical proposal.
    ConflictingProposal {
        /// The block_id that caused the conflict.
        block_id: [u8; 32],
        /// The proposer index of the existing proposal.
        existing_proposer: u16,
        /// The proposer index of the new proposal.
        new_proposer: u16,
    },
}

impl fmt::Display for BlockStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BlockStoreError::ConflictingProposal {
                block_id,
                existing_proposer,
                new_proposer,
            } => {
                write!(
                    f,
                    "conflicting proposal for block_id {:?}: proposals differ (existing_proposer={}, new_proposer={})",
                    block_id, existing_proposer, new_proposer
                )
            }
        }
    }
}

impl std::error::Error for BlockStoreError {}

// ============================================================================
// StoredBlock
// ============================================================================

/// A stored block entry containing the block_id and shared proposal.
#[derive(Debug, Clone)]
pub struct StoredBlock {
    /// The block identifier computed from the proposal header.
    pub block_id: [u8; 32],
    /// The shared reference to the block proposal.
    pub proposal: SharedProposal,
    /// The height of the block (from the proposal header).
    pub height: u64,
}

// ============================================================================
// BlockStore
// ============================================================================

/// A local in-memory store for block proposals.
///
/// This struct provides a simple key-value store where:
/// - Keys are `[u8; 32]` block IDs (computed from proposal headers)
/// - Values are `SharedProposal` (Arc<BlockProposal>) objects
///
/// The block ID is computed deterministically from the proposal header fields
/// using `derive_block_id_from_header()`, which ensures that:
/// - Both proposer and followers derive the same block_id for the same proposal
/// - Block IDs are unique per (proposer, view, parent_block_id) tuple
#[derive(Debug, Clone)]
pub struct BlockStore {
    /// Internal storage mapping block_id -> StoredBlock
    inner: HashMap<[u8; 32], StoredBlock>,
}

impl Default for BlockStore {
    fn default() -> Self {
        Self::new()
    }
}

impl BlockStore {
    /// Create a new, empty `BlockStore`.
    pub fn new() -> Self {
        BlockStore {
            inner: HashMap::new(),
        }
    }

    /// Derive a block ID from proposal header fields.
    ///
    /// This function uses the same derivation logic as `BasicHotStuffEngine::derive_block_id_from_header()`:
    /// - Bytes 0-7: proposer ID (little-endian u64)
    /// - Bytes 8-15: view/height (little-endian u64)
    /// - Bytes 16-31: first 16 bytes of parent_block_id
    ///
    /// # Arguments
    ///
    /// - `proposer`: The validator ID of the block proposer
    /// - `view`: The view/height of the block
    /// - `parent_block_id`: The parent block's ID
    ///
    /// # Returns
    ///
    /// A 32-byte block ID.
    pub fn derive_block_id_from_header(
        proposer: ValidatorId,
        view: u64,
        parent_block_id: &[u8; 32],
    ) -> [u8; 32] {
        let mut id = [0u8; 32];
        // Encode proposer id in the first 8 bytes
        let proposer_bytes = proposer.0.to_le_bytes();
        id[..8].copy_from_slice(&proposer_bytes);
        // Encode view in bytes 8-15
        let view_bytes = view.to_le_bytes();
        id[8..16].copy_from_slice(&view_bytes);
        // Copy first 16 bytes of parent_block_id for uniqueness
        id[16..32].copy_from_slice(&parent_block_id[..16]);
        id
    }

    /// Compute the block ID for a given proposal.
    ///
    /// This extracts the proposer_index, height, and parent_block_id from the
    /// proposal header and computes the block ID using `derive_block_id_from_header()`.
    ///
    /// # Arguments
    ///
    /// - `proposal`: The block proposal to compute the ID for
    ///
    /// # Returns
    ///
    /// A 32-byte block ID.
    pub fn compute_block_id(proposal: &BlockProposal) -> [u8; 32] {
        let proposer = ValidatorId::new(proposal.header.proposer_index as u64);
        let view = proposal.header.height;
        let parent_block_id = &proposal.header.parent_block_id;
        Self::derive_block_id_from_header(proposer, view, parent_block_id)
    }

    /// Store a proposal in the block store.
    ///
    /// The block ID is computed automatically from the proposal header.
    /// If a proposal with the same block ID already exists, it will be overwritten.
    ///
    /// # Arguments
    ///
    /// - `proposal`: The block proposal to store
    ///
    /// # Returns
    ///
    /// The computed block ID for the stored proposal.
    pub fn store_proposal(&mut self, proposal: &BlockProposal) -> [u8; 32] {
        let block_id = Self::compute_block_id(proposal);
        let height = proposal.header.height;
        let shared = Arc::new(proposal.clone());
        self.inner.insert(
            block_id,
            StoredBlock {
                block_id,
                proposal: shared,
                height,
            },
        );
        block_id
    }

    /// Store a proposal with a pre-computed block ID.
    ///
    /// This method allows storing a proposal with a block ID that was computed
    /// elsewhere (e.g., by the consensus engine). Use this when you already
    /// have the block ID and don't want to recompute it.
    ///
    /// # Arguments
    ///
    /// - `block_id`: The pre-computed block ID
    /// - `proposal`: The block proposal to store
    pub fn store_proposal_with_id(&mut self, block_id: [u8; 32], proposal: &BlockProposal) {
        let height = proposal.header.height;
        let shared = Arc::new(proposal.clone());
        self.inner.insert(
            block_id,
            StoredBlock {
                block_id,
                proposal: shared,
                height,
            },
        );
    }

    /// Idempotent insert of a proposal into the block store.
    ///
    /// The block ID is computed automatically from the proposal header.
    ///
    /// # Behavior
    ///
    /// - If no proposal exists for the computed block_id, the proposal is inserted.
    /// - If a proposal with the same block_id and identical content already exists,
    ///   this is treated as a no-op and returns `Ok(block_id)`.
    /// - If a proposal with the same block_id but **different** content exists,
    ///   returns `Err(BlockStoreError::ConflictingProposal)`.
    ///
    /// # Arguments
    ///
    /// - `proposal`: The block proposal to insert
    ///
    /// # Returns
    ///
    /// `Ok(block_id)` on success (including idempotent re-inserts), or
    /// `Err(BlockStoreError::ConflictingProposal)` if the block_id maps to a
    /// different proposal.
    pub fn insert(&mut self, proposal: BlockProposal) -> Result<[u8; 32], BlockStoreError> {
        let block_id = Self::compute_block_id(&proposal);
        let height = proposal.header.height;
        let shared = Arc::new(proposal);

        if let Some(existing) = self.inner.get(&block_id) {
            // If the same block_id with an identical proposal is inserted again,
            // treat this as idempotent and return Ok without error.
            if *existing.proposal == *shared {
                return Ok(block_id);
            }

            // If the same block_id maps to a different proposal, this is a serious
            // consistency error.
            return Err(BlockStoreError::ConflictingProposal {
                block_id,
                existing_proposer: existing.proposal.header.proposer_index,
                new_proposer: shared.header.proposer_index,
            });
        }

        // Otherwise, insert normally.
        self.inner.insert(
            block_id,
            StoredBlock {
                block_id,
                proposal: shared,
                height,
            },
        );

        Ok(block_id)
    }

    /// Retrieve a stored block entry by its block ID.
    ///
    /// # Arguments
    ///
    /// - `block_id`: The block ID to look up
    ///
    /// # Returns
    ///
    /// A reference to the stored `StoredBlock`, or `None` if not found.
    pub fn get(&self, block_id: &[u8; 32]) -> Option<&StoredBlock> {
        self.inner.get(block_id)
    }

    /// Check if a proposal with the given block ID exists in the store.
    ///
    /// # Arguments
    ///
    /// - `block_id`: The block ID to check
    ///
    /// # Returns
    ///
    /// `true` if a proposal with this ID exists, `false` otherwise.
    pub fn contains(&self, block_id: &[u8; 32]) -> bool {
        self.inner.contains_key(block_id)
    }

    /// Get the number of proposals stored.
    ///
    /// # Returns
    ///
    /// The count of stored proposals.
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Check if the store is empty.
    ///
    /// # Returns
    ///
    /// `true` if no proposals are stored, `false` otherwise.
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// Get an iterator over all stored (block_id, stored_block) pairs.
    ///
    /// # Returns
    ///
    /// An iterator over references to stored entries.
    pub fn iter(&self) -> impl Iterator<Item = (&[u8; 32], &StoredBlock)> {
        self.inner.iter()
    }

    /// Clear all stored proposals.
    ///
    /// This removes all proposals from the store, freeing memory.
    pub fn clear(&mut self) {
        self.inner.clear();
    }

    /// Remove all stored proposals with height < min_height.
    ///
    /// This is safe once those blocks are finalized and no longer needed
    /// for commit or ledger application.
    pub fn prune_below(&mut self, min_height: u64) {
        self.inner.retain(|_, stored| stored.height >= min_height);
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use qbind_wire::consensus::BlockHeader;

    fn make_test_proposal(proposer_index: u16, height: u64, parent: [u8; 32]) -> BlockProposal {
        BlockProposal {
            header: BlockHeader {
                version: 1,
                chain_id: 1,
                epoch: 0,
                height,
                round: height,
                parent_block_id: parent,
                payload_hash: [0u8; 32],
                proposer_index,
                suite_id: qbind_wire::DEFAULT_CONSENSUS_SUITE_ID,
                tx_count: 0,
                timestamp: 0,
                payload_kind: qbind_wire::PAYLOAD_KIND_NORMAL,
                next_epoch: 0,
                batch_commitment: [0u8; 32],
            },
            qc: None,
            txs: vec![],
            signature: vec![],
        }
    }

    #[test]
    fn block_store_new_is_empty() {
        let store = BlockStore::new();
        assert!(store.is_empty());
        assert_eq!(store.len(), 0);
    }

    #[test]
    fn block_store_stores_and_retrieves_proposal() {
        let mut store = BlockStore::new();
        let proposal = make_test_proposal(1, 0, [0u8; 32]);

        let block_id = store.store_proposal(&proposal);

        assert!(!store.is_empty());
        assert_eq!(store.len(), 1);
        assert!(store.contains(&block_id));

        let retrieved = store.get(&block_id);
        assert!(retrieved.is_some());
        let stored = retrieved.unwrap();
        assert_eq!(stored.proposal.header.height, proposal.header.height);
        assert_eq!(
            stored.proposal.header.proposer_index,
            proposal.header.proposer_index
        );
    }

    #[test]
    fn block_store_compute_block_id_matches_derive() {
        let proposal = make_test_proposal(5, 10, [1u8; 32]);

        let computed = BlockStore::compute_block_id(&proposal);
        let derived = BlockStore::derive_block_id_from_header(ValidatorId::new(5), 10, &[1u8; 32]);

        assert_eq!(computed, derived);
    }

    #[test]
    fn block_store_different_proposals_have_different_ids() {
        let proposal1 = make_test_proposal(1, 0, [0u8; 32]);
        let proposal2 = make_test_proposal(2, 0, [0u8; 32]);
        let proposal3 = make_test_proposal(1, 1, [0u8; 32]);

        let id1 = BlockStore::compute_block_id(&proposal1);
        let id2 = BlockStore::compute_block_id(&proposal2);
        let id3 = BlockStore::compute_block_id(&proposal3);

        assert_ne!(id1, id2, "Different proposers should have different IDs");
        assert_ne!(id1, id3, "Different heights should have different IDs");
        assert_ne!(id2, id3, "All three should be different");
    }

    #[test]
    fn block_store_clear_removes_all() {
        let mut store = BlockStore::new();
        store.store_proposal(&make_test_proposal(1, 0, [0u8; 32]));
        store.store_proposal(&make_test_proposal(2, 1, [0u8; 32]));

        assert_eq!(store.len(), 2);

        store.clear();

        assert!(store.is_empty());
        assert_eq!(store.len(), 0);
    }

    #[test]
    fn block_store_iter_returns_all_entries() {
        let mut store = BlockStore::new();
        let p1 = make_test_proposal(1, 0, [0u8; 32]);
        let p2 = make_test_proposal(2, 1, [0u8; 32]);

        let id1 = store.store_proposal(&p1);
        let id2 = store.store_proposal(&p2);

        let entries: Vec<_> = store.iter().collect();
        assert_eq!(entries.len(), 2);

        let ids: Vec<_> = entries.iter().map(|(id, _)| **id).collect();
        assert!(ids.contains(&id1));
        assert!(ids.contains(&id2));
    }

    #[test]
    fn block_store_store_with_id() {
        let mut store = BlockStore::new();
        let proposal = make_test_proposal(1, 0, [0u8; 32]);
        let custom_id = [42u8; 32];

        store.store_proposal_with_id(custom_id, &proposal);

        assert!(store.contains(&custom_id));
        assert_eq!(store.len(), 1);

        let retrieved = store.get(&custom_id);
        assert!(retrieved.is_some());
    }

    #[test]
    fn block_store_get_nonexistent_returns_none() {
        let store = BlockStore::new();
        let nonexistent = [99u8; 32];

        assert!(store.get(&nonexistent).is_none());
        assert!(!store.contains(&nonexistent));
    }

    #[test]
    fn block_store_overwrite_replaces_proposal() {
        let mut store = BlockStore::new();

        // Store initial proposal
        let p1 = make_test_proposal(1, 0, [0u8; 32]);
        let block_id = store.store_proposal(&p1);
        assert_eq!(store.len(), 1);

        // Store again with same header fields (same block_id)
        let mut p2 = make_test_proposal(1, 0, [0u8; 32]);
        p2.txs = vec![vec![1, 2, 3]]; // Different transactions
        let block_id2 = store.store_proposal(&p2);

        // Should be the same block_id
        assert_eq!(block_id, block_id2);
        // Should still have only one entry
        assert_eq!(store.len(), 1);

        // Should return the newer proposal
        let stored = store.get(&block_id).unwrap();
        assert_eq!(stored.proposal.txs.len(), 1);
    }

    #[test]
    fn derive_block_id_from_header_consistency() {
        // Test that the derivation is consistent with BasicHotStuffEngine's method
        let proposer = ValidatorId::new(42);
        let view = 100u64;
        let parent = [0xABu8; 32];

        let id = BlockStore::derive_block_id_from_header(proposer, view, &parent);

        // Verify the structure:
        // - Bytes 0-7: proposer ID (42 in little-endian)
        let expected_proposer_bytes = 42u64.to_le_bytes();
        assert_eq!(&id[..8], &expected_proposer_bytes);

        // - Bytes 8-15: view (100 in little-endian)
        let expected_view_bytes = 100u64.to_le_bytes();
        assert_eq!(&id[8..16], &expected_view_bytes);

        // - Bytes 16-31: first 16 bytes of parent_block_id
        assert_eq!(&id[16..32], &parent[..16]);
    }

    // ========================================================================
    // R207 — committed-body custody qualification at the shipping lookup key
    //
    // Test-only (no production change). The shipping `BlockStore` lookup key
    // (`compute_block_id`) is derived from proposer, view and the first 16 bytes
    // of the parent id ONLY (see `derive_block_id_from_header`); it EXCLUDES the
    // transaction bytes. So a key-correct lookup does not by itself establish
    // that the retained entry is the exact ordered body an independent reference
    // expects: a vacant key may accept incorrect bytes, and a successful lookup
    // may return incorrect bytes even when the computed key is correct.
    //
    // This control layers an independent key-AND-body custody check over the
    // real `compute_block_id` / `insert` / `get` surface. A fixture custodian
    // owns an independent copy of the expected exact ordered transaction blobs
    // (captured BEFORE any insertion or lookup) and compares the full ordered
    // `Vec<Vec<u8>>` — including position and transaction boundaries — on first
    // admission and before accepting any lookup result. It returns a typed
    // refusal for a missing entry or a same-key/different-body entry, while the
    // trusted reference and the store stay intact. The fixture custodian is the
    // only role that could consider retry eligibility; a refusal delivers no
    // body and authorizes neither retry nor retirement (R79).
    // ========================================================================

    /// Typed custody refusal (test-only).
    #[derive(Debug, PartialEq, Eq)]
    enum CustodyRefusal {
        /// No stored entry exists for the reference key.
        MissingBody,
        /// An entry exists for the key (or an admission was attempted) whose exact
        /// ordered body does not match the independently retained reference
        /// (same-key / different-body).
        BodyConflict,
        /// An entry exists under the reference map key and its exact ordered body
        /// matches the reference, but the stored proposal does not itself DERIVE
        /// the reference key (R208: the map-slot label alone is insufficient —
        /// `store_proposal_with_id` can place a proposal under an arbitrary key).
        KeyMismatch,
    }

    /// A fixture custodian owning an independent copy of the expected exact
    /// ordered transaction blobs, checked against the real store on admission
    /// and lookup (test-only).
    struct BodyCustodian {
        expected_key: [u8; 32],
        expected_body: Vec<Vec<u8>>,
    }

    impl BodyCustodian {
        /// Capture the independent reference (lookup key + exact ordered body)
        /// from a trusted proposal, BEFORE any store insertion or lookup.
        fn new(reference: &BlockProposal) -> Self {
            BodyCustodian {
                expected_key: BlockStore::compute_block_id(reference),
                expected_body: reference.txs.clone(),
            }
        }

        /// Admit a proposal into the real store only if its computed key AND its
        /// full ordered body match the retained reference. The body check runs
        /// BEFORE the real `insert`, so a vacant store never accepts wrong bytes.
        fn admit(
            &self,
            store: &mut BlockStore,
            proposal: &BlockProposal,
        ) -> Result<[u8; 32], CustodyRefusal> {
            let key = BlockStore::compute_block_id(proposal);
            if key != self.expected_key || proposal.txs != self.expected_body {
                return Err(CustodyRefusal::BodyConflict);
            }
            // Key and exact body match the reference; use the real guarded insert.
            match store.insert(proposal.clone()) {
                Ok(id) => Ok(id),
                Err(_) => Err(CustodyRefusal::BodyConflict),
            }
        }

        /// Resolve the retained body for the reference key, accepting the lookup
        /// result only if the stored entry's exact ordered body matches the
        /// independently retained reference.
        fn lookup(&self, store: &BlockStore) -> Result<Vec<Vec<u8>>, CustodyRefusal> {
            let stored = store
                .get(&self.expected_key)
                .ok_or(CustodyRefusal::MissingBody)?;
            if stored.proposal.txs != self.expected_body {
                return Err(CustodyRefusal::BodyConflict);
            }
            // R208: the stored proposal must itself DERIVE the reference key. The
            // map-slot label alone is insufficient — `store_proposal_with_id` can
            // place a proposal carrying the exact reference body under an arbitrary
            // key. This check runs after (and so preserves) the MissingBody and
            // same-key BodyConflict outcomes above.
            if BlockStore::compute_block_id(&stored.proposal) != self.expected_key {
                return Err(CustodyRefusal::KeyMismatch);
            }
            Ok(stored.proposal.txs.clone())
        }
    }

    #[test]
    fn block_store_committed_body_custody_qualification() {
        // Two distinct transaction blobs. The "conflicting" body is the same two
        // blobs in SWAPPED order, so both proposals share their ID inputs
        // (proposer, view, parent) — hence an EQUAL computed key — but differ in
        // exact ordered body (position/boundaries differ).
        let tx_a = vec![0xA1u8, 0xA2, 0xA3, 0xA4];
        let tx_b = vec![0xB1u8, 0xB2];

        let mut exact = make_test_proposal(7, 42, [0x11u8; 32]);
        exact.txs = vec![tx_a.clone(), tx_b.clone()];
        let mut conflicting = make_test_proposal(7, 42, [0x11u8; 32]);
        conflicting.txs = vec![tx_b.clone(), tx_a.clone()]; // swapped order

        // Same-key / different-body premise (why key-only lookup is insufficient).
        let key_exact = BlockStore::compute_block_id(&exact);
        let key_conf = BlockStore::compute_block_id(&conflicting);
        assert_eq!(
            key_exact, key_conf,
            "fixed ID inputs => equal computed lookup keys"
        );
        assert_ne!(
            exact.txs, conflicting.txs,
            "the two ordered bodies differ (position/boundaries)"
        );

        // The custodian captures its independent reference before any store op.
        let custodian = BodyCustodian::new(&exact);
        let reference_snapshot = custodian.expected_body.clone();

        // --- Case 1: exact key and body -------------------------------------
        {
            let mut store = BlockStore::new();
            let id = custodian
                .admit(&mut store, &exact)
                .expect("exact key+body is admitted");
            assert_eq!(id, key_exact);
            assert_eq!(store.len(), 1);
            let body = custodian.lookup(&store).expect("exact body resolves");
            assert_eq!(
                body, custodian.expected_body,
                "lookup returns the exact ordered body"
            );
            // The custodian still retains its independent reference afterward.
            assert_eq!(custodian.expected_body, reference_snapshot);
            eprintln!(
                "[R207] exact-body success: custody lookup returned the exact ordered body \
                 ({} txs) under key {:02x?}..",
                body.len(),
                &key_exact[..4]
            );
        }

        // --- Case 2a: same key, different body, on an EMPTY store -----------
        {
            let mut store = BlockStore::new();
            let refusal = custodian
                .admit(&mut store, &conflicting)
                .expect_err("wrong body must be refused");
            assert_eq!(refusal, CustodyRefusal::BodyConflict);
            assert!(store.is_empty(), "no mutation: the vacant store stays empty");
            // Demonstrate the insufficiency of the key-only/duplicate guard: a
            // bare `insert` on a VACANT key accepts the wrong bytes with no
            // independent body reference.
            let mut bare = BlockStore::new();
            assert!(
                bare.insert(conflicting.clone()).is_ok(),
                "the existing guard accepts wrong bytes on a vacant key"
            );
            assert_eq!(custodian.expected_body, reference_snapshot, "reference intact");
            eprintln!(
                "[R207] negative-control: a bare key-only insert ACCEPTED the wrong ordered body \
                 on a vacant key (bare.len()={}); the custody admit refused it with {:?} and left \
                 the custody store empty",
                bare.len(),
                CustodyRefusal::BodyConflict
            );
        }

        // --- Case 2b: same key, different body, replacing an accepted exact --
        {
            let mut store = BlockStore::new();
            custodian
                .admit(&mut store, &exact)
                .expect("exact admitted first");
            let refusal = custodian
                .admit(&mut store, &conflicting)
                .expect_err("replacement of the accepted exact body must be refused");
            assert_eq!(refusal, CustodyRefusal::BodyConflict);
            // The exact original stays intact; the rejected attempt delivered nothing.
            let body = custodian.lookup(&store).expect("the original still resolves");
            assert_eq!(body, reference_snapshot, "exact original intact after refusal");
            assert_eq!(store.len(), 1);
            assert_eq!(custodian.expected_body, reference_snapshot, "reference intact");
        }

        // --- Case 3: missing body -------------------------------------------
        {
            let mut store = BlockStore::new();
            // An unrelated entry under a DIFFERENT key, to show it is untouched.
            let unrelated = make_test_proposal(9, 1, [0x22u8; 32]);
            let unrelated_id = store.store_proposal(&unrelated);
            assert_ne!(unrelated_id, custodian.expected_key);
            // The custodian's reference key was never populated.
            let refusal = custodian
                .lookup(&store)
                .expect_err("an unpopulated key must yield a typed missing-body refusal");
            assert_eq!(refusal, CustodyRefusal::MissingBody);
            assert_eq!(store.len(), 1, "no store mutation on a missing-body lookup");
            assert!(store.contains(&unrelated_id), "unrelated entry intact");
            assert_eq!(custodian.expected_body, reference_snapshot, "reference intact");
        }

        // --- Case 4: discriminating comparison vs the key-only overwrite path --
        {
            // A SEPARATE real store exercised through the ordinary key-only
            // surface (`store_proposal` + `get`) — the existing overwrite path.
            let mut key_only = BlockStore::new();
            let id1 = key_only.store_proposal(&exact);
            let id2 = key_only.store_proposal(&conflicting); // overwrite under the same key
            assert_eq!(id1, id2, "same computed key under the key-only path");
            assert_eq!(key_only.len(), 1);
            // A key-correct lookup now returns the CONFLICTING ordered body.
            let got = key_only.get(&id1).expect("key-only lookup succeeds");
            assert_eq!(
                got.proposal.txs, conflicting.txs,
                "key-only get returns the wrong ordered body under the correct key"
            );
            assert_ne!(got.proposal.txs, reference_snapshot);
            // Passing that key-only store through the custody lookup flags the
            // conflict, while the separately held original reference stays intact.
            let refusal = custodian
                .lookup(&key_only)
                .expect_err("custody lookup must reject the key-correct but body-wrong entry");
            assert_eq!(refusal, CustodyRefusal::BodyConflict);
            assert_eq!(custodian.expected_body, reference_snapshot, "reference intact");
            eprintln!(
                "[R207] negative-control: the key-only overwrite path made get() return the \
                 CONFLICTING ordered body under the correct key; custody lookup refused with {:?} \
                 while the separately retained reference stayed intact",
                refusal
            );
        }
    }

    // ========================================================================
    // R208 — derived-key correspondence at the custody lookup (test-only)
    //
    // R207's `BodyCustodian::lookup` resolved `get(&expected_key)` and checked
    // only the exact ordered body. But `BlockStore::store_proposal_with_id`
    // stores the caller's key as BOTH the map key and `StoredBlock.block_id`
    // without deriving it from the proposal, so a proposal carrying the exact
    // reference body under a DIFFERENT key-derivation header (e.g. a different
    // proposer) can occupy the reference slot. The slot label and the body both
    // match, yet the stored proposal does not itself derive the reference key.
    // R208 adds that correspondence check to the (test-local) lookup and refuses
    // with a typed `KeyMismatch`, preserving the missing-body and same-key
    // body-conflict outcomes and leaving the stored entry and reference intact.
    // ========================================================================
    #[test]
    fn block_store_derived_key_mismatch_custody_qualification() {
        // Capture the independent reference (key + exact ordered body) first.
        let mut reference = make_test_proposal(7, 42, [0x33u8; 32]);
        reference.txs = vec![vec![0xC1u8, 0xC2], vec![0xD1u8, 0xD2, 0xD3]];
        let ref_key = BlockStore::compute_block_id(&reference);
        let ref_body = reference.txs.clone();

        // A fixture copy with the SAME ordered transaction blobs but a different
        // key-derivation header field (proposer), so its DERIVED key differs.
        let mut copy = make_test_proposal(8, 42, [0x33u8; 32]); // proposer 8 != 7
        copy.txs = reference.txs.clone();
        let copy_key = BlockStore::compute_block_id(&copy);
        assert_ne!(
            copy_key, ref_key,
            "a different proposer derives a different key"
        );
        assert_eq!(
            copy.txs, reference.txs,
            "the ordered transaction blobs are exactly equal"
        );

        // Place the copy under the REFERENCE key via the real explicit-key store,
        // so the map slot label matches the reference key while the stored
        // proposal itself derives a different key.
        let mut store = BlockStore::new();
        store.store_proposal_with_id(ref_key, &copy);

        // Guard assertions: the slot is populated, labelled with the reference
        // key, and holds the exact reference body — so a refusal below is a
        // genuine derived-key mismatch, not a missing body, a label mismatch, or
        // a different transaction body.
        let stored = store.get(&ref_key).expect("the slot is populated");
        assert_eq!(
            stored.block_id, ref_key,
            "stored label equals the reference key"
        );
        assert_eq!(
            stored.proposal.txs, ref_body,
            "stored body equals the reference body"
        );
        assert_ne!(
            BlockStore::compute_block_id(&stored.proposal),
            ref_key,
            "but the stored proposal's own derived key differs from the reference key"
        );

        let custodian = BodyCustodian::new(&reference);
        let reference_snapshot = custodian.expected_body.clone();

        // The strengthened lookup recomputes the stored proposal's derived key
        // and refuses the derived-key mismatch with a typed refusal even though
        // the slot label and the ordered body both match.
        let refusal = custodian
            .lookup(&store)
            .expect_err("a derived-key mismatch must be refused even when the body matches");
        assert_eq!(refusal, CustodyRefusal::KeyMismatch);

        // The stored proposal and the independent reference remain intact.
        let still = store
            .get(&ref_key)
            .expect("the slot is still populated after refusal");
        assert_eq!(still.proposal.txs, ref_body, "stored body intact after refusal");
        assert_eq!(still.block_id, ref_key);
        assert_eq!(custodian.expected_body, reference_snapshot, "reference intact");
        eprintln!(
            "[R208] derived-key mismatch: the slot label matched the reference key and the \
             ordered body matched, but the stored proposal derived a different key; custody \
             lookup refused with {:?} while the stored entry and the retained reference stayed \
             intact",
            refusal
        );
    }
}
