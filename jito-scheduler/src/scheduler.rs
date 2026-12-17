//! Agave's greedy scheduler and BundleStage's bundle lane, outside the validator, on its bindings.

use {
    crate::{
        block_engine::{Received, Refusal, Verified},
        tip_crank::{Bank, CRANK_RETRY, Crank},
    },
    agave_reserved_account_keys::ReservedAccountKeys,
    agave_scheduler_bindings::{
        CheckResponseRegion, CheckWorkerToPackMessage, ExecutionResponseRegion,
        ExecutionWorkerToPackMessage, LEADER_READY, NOT_LEADER, PackToCheckWorkerMessage,
        PackToExecutionWorkerMessage, ProgressMessage, SharableTransactionBatchRegion,
        SharableTransactionRegion, TpuToPackMessage, check_message_flags, execution_message_flags,
        processed_codes,
        worker_message_types::{
            CheckResponse, ExecutionResponse, age_nonce_check_flags, fee_payer_balance_flags,
            not_included_reasons as reasons, parsing_and_sanitization_flags, resolve_flags,
            scheduling_details_flags, status_cache_check_flags,
        },
    },
    agave_scheduler_handshake::{ClientCheckWorkerSession, ClientWorkerSession},
    agave_scheduling_utils::{
        pubkeys_ptr::PubkeysPtr,
        responses_region::{CheckResponsesPtr, ExecutionResponsesPtr},
        thread_aware_account_locks::{ThreadAwareAccountLocks, ThreadId, ThreadSet},
    },
    agave_transaction_view::{
        resolved_transaction_view::ResolvedTransactionView,
        transaction_view::{SanitizedTransactionView, UnsanitizedTransactionView},
    },
    ahash::{AHashMap, AHashSet},
    log::{debug, warn},
    rts_alloc::Allocator,
    solana_clock::DEFAULT_MS_PER_SLOT,
    solana_message::v0::LoadedAddresses,
    solana_metrics::datapoint_info,
    solana_pubkey::Pubkey,
    solana_rent::{ACCOUNT_STORAGE_OVERHEAD, DEFAULT_LAMPORTS_PER_BYTE},
    solana_svm_transaction::svm_message::{SVMMessage as _, SVMStaticMessage as _},
    std::{
        cmp::Reverse,
        collections::{BTreeSet, HashSet, VecDeque},
        num::Saturating,
        ops::Bound,
        time::{Duration, Instant},
    },
};

/// Agave's greedy scheduler: `MAX_BLOCK_UNITS / 4` in flight, split over the
/// workers.
const TARGET_SCHEDULED_CUS: u64 = 60_000_000 / 4;
const MAX_SCANNED_PER_PASS: usize = 100_000;
/// `TARGET_NUM_TRANSACTIONS_PER_BATCH`.
const BATCH_TRANSACTIONS: usize = 64;
/// `DEFAULT_TARGET_ENTRY_BYTES_PER_BATCH`: 15% of
/// `get_data_shred_bytes_per_batch_typical()`, 32 data shreds of 963 bytes.
const BATCH_BYTES: usize = 4_622;
/// `ENTRY_OVERHEAD_BYTES`: where Agave starts counting a batch's bytes.
const ENTRY_OVERHEAD_BYTES: usize = 48;
/// `DEFAULT_SCHEDULER_PACING_FILL_TIME_MILLIS`.
pub const FILL_TIME_MS: u64 = DEFAULT_MS_PER_SLOT - NON_FILL_TIME_MS;
/// `DEFAULT_SCHEDULER_PACING_NON_FILL_TIME_MILLIS`.
const NON_FILL_TIME_MS: u64 = 50;
/// 42 check responses of 96 bytes fill a 4 KiB allocator block.
const CHECK_BATCH: usize = 42;
const CHECKS_IN_FLIGHT: usize = 64;
/// Agave's `CHECK_CHUNK`.
const RECHECK_CHUNK: usize = 128;
/// What Agave's recheck asks of the bank: age, nonce and the status cache.
const RECHECK_FLAGS: u16 =
    check_message_flags::AGE_NONCE_CHECKS | check_message_flags::STATUS_CACHE_CHECKS;
/// Agave's ingress checks; the status cache is checked at execution.
const CHECK_FLAGS: u16 = check_message_flags::AGE_NONCE_CHECKS
    | check_message_flags::LOAD_FEE_PAYER_BALANCE
    | check_message_flags::LOAD_ADDRESS_LOOKUP_TABLES
    | check_message_flags::CALCULATE_SCHEDULING_DETAILS;
/// What `BundleStorage` checked at admission. Age, nonce and fee payer wait for
/// execution, where a member may depend on an earlier one.
const BUNDLE_CHECK_FLAGS: u16 = check_message_flags::LOAD_ADDRESS_LOOKUP_TABLES
    | check_message_flags::CALCULATE_SCHEDULING_DETAILS;
const BUNDLE_FLAGS: u16 =
    execution_message_flags::ALL_OR_NOTHING | execution_message_flags::DROP_ON_FAILURE;
const BURN_PERCENT: u64 = 50;
/// `Rent::default().minimum_balance(0)`: the check response gives a payer's
/// balance only, so it is taken for a data-less system account.
const RENT_EXEMPT_PAYER: u64 = ACCOUNT_STORAGE_OVERHEAD * DEFAULT_LAMPORTS_PER_BYTE;
/// BundleStage's sleep between bank lock probes.
const RETRY_BACKOFF: Duration = Duration::from_millis(1);
/// `MAX_BUNDLE_RETRY_DURATION`: how long BundleStage waited for the bank's
/// account locks before parking a bundle for the next slot.
const MAX_BUNDLE_LOCK_WAIT: Duration = Duration::from_millis(40);
/// `BUNDLE_WINDOW_SIZE`: the bundles BundleStage pre-locked against transactions.
const BUNDLE_WINDOW: usize = 10;
/// `BundleStorage`'s capacity in transactions.
const MAX_BUNDLE_TRANSACTIONS: usize = 2_000;
/// `HOLD_TRANSACTIONS_SLOT_OFFSET`: BundleStage dropped its bundles when the
/// next leader slot was this far.
const HOLD_SLOTS: u64 = 20;
/// `TOTAL_BUFFERED_PACKETS`: Agave's container capacity, counting the
/// transactions in flight.
const MAX_TRANSACTIONS: usize = 100_000;
/// Agave's `CHANNEL_CAPACITY`, its bound on transactions waiting for a check.
const MAX_UNCHECKED: usize = 10_000;
/// BundleStage's `maybe_report(20)`.
const REPORT_INTERVAL: Duration = Duration::from_millis(20);

type Region = SharableTransactionRegion;
type Locks = Vec<(Pubkey, bool)>;

struct Item {
    seq: u64,
    /// Agave's tie-break between equal priorities; kept on retry.
    admitted: u64,
    regions: Vec<Region>,
    /// A bundle's region array, sent as its batch.
    bundle: Option<usize>,
    /// The validated durable nonce this transaction holds in `nonces`.
    nonce: Option<Pubkey>,
    locks: Locks,
    priority: u64,
    cost: u64,
    not_before: Option<Instant>,
    /// Over a block limit, or held by the bank's account locks past
    /// `MAX_BUNDLE_LOCK_WAIT`, in that slot: waits for the next one.
    after_slot: Option<u64>,
    /// When the bank's account locks first held this bundle back.
    in_use_since: Option<Instant>,
}

enum Checking {
    Transactions(Vec<Item>),
    Bundle(Item),
    /// Out of the queue while checked: nothing may run and free them.
    Recheck(Vec<Item>),
}

struct Batch {
    items: Vec<Item>,
    array: usize,
    cus: u64,
}

struct Building {
    items: Vec<Item>,
    bytes: usize,
    cus: u64,
}

impl Default for Building {
    fn default() -> Self {
        Self {
            items: Vec::new(),
            bytes: ENTRY_OVERHEAD_BYTES,
            cus: 0,
        }
    }
}

/// Agave's `CostPacer`, set on the slot's first `LEADER_READY` progress. It
/// paces transactions only: BundleStage never was, but its CUs count as used.
#[derive(Clone, Copy)]
struct Pacer {
    start: Instant,
    /// The remaining CUs then, the block's limit: nothing has run yet, and the
    /// progress message carries no limit.
    limit: u64,
    /// `None` when pacing is disabled.
    fill_ms: Option<u64>,
}

impl Pacer {
    fn new(progress: &ProgressMessage, now: Instant, fill_ms: Option<u64>) -> Self {
        let slot_ms = u64::from(progress.target_bank_time_ms);
        Self {
            start: now,
            limit: progress.remaining_cost_units,
            fill_ms: fill_ms.map(|fill_ms| {
                if fill_ms > slot_ms {
                    slot_ms.saturating_sub(NON_FILL_TIME_MS).max(1)
                } else {
                    fill_ms
                }
            }),
        }
    }

    fn elapsed_ms(&self, now: Instant) -> u64 {
        u64::try_from(now.saturating_duration_since(self.start).as_millis()).unwrap_or(u64::MAX)
    }

    /// `scheduling_budget`: the CUs allowed by now less those used.
    fn budget(&self, now: Instant, remaining: u64) -> u64 {
        let elapsed_ms = self.elapsed_ms(now);
        let target = match self.fill_ms {
            Some(fill_ms) if elapsed_ms < fill_ms => self
                .limit
                .checked_div(fill_ms)
                .unwrap_or(0)
                .saturating_mul(elapsed_ms),
            _ => self.limit,
        };
        target.saturating_sub(self.limit.saturating_sub(remaining))
    }

    /// The budget grows each millisecond until the fill time.
    fn next_step(&self, now: Instant) -> Option<Instant> {
        let elapsed_ms = self.elapsed_ms(now);
        self.fill_ms
            .filter(|fill_ms| elapsed_ms < *fill_ms)
            .and_then(|_| {
                self.start
                    .checked_add(Duration::from_millis(elapsed_ms.saturating_add(1)))
            })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Landed,
    Now,
    InUse,
    NextSlot,
    Dropped,
    /// A member's account locks are invalid; BundleStage's pre-lock refused it.
    Unlockable,
}

/// `bundle_stage-loop_stats`, counted as `BundleStageLoopMetrics` counted them.
#[derive(Default, PartialEq)]
struct BundleStats {
    num_bundles_received: Saturating<u64>,
    num_packets_received: Saturating<u64>,
    newly_buffered_bundles_count: Saturating<u64>,
    current_buffered_bundles_count: Saturating<u64>,
    current_buffered_packets_count: Saturating<u64>,
    cost_model_buffered_bundles_count: Saturating<u64>,
    num_bundles_dropped: Saturating<u64>,
    num_bundles_cleared: Saturating<u64>,
    num_bundles_dropped_empty_batch: Saturating<u64>,
    num_bundles_dropped_container_full: Saturating<u64>,
    num_bundles_dropped_packet_marked_discard: Saturating<u64>,
    num_bundles_dropped_packet_filter_error: Saturating<u64>,
    num_bundles_dropped_bundle_too_large: Saturating<u64>,
    num_bundles_dropped_duplicate_transaction: Saturating<u64>,
    bundle_lock_errors: Saturating<u64>,
    bundles_processed: Saturating<u64>,
    bundles_failed: Saturating<u64>,
    bundles_retried: Saturating<u64>,
}

impl BundleStats {
    fn received(&mut self, packets: usize) {
        self.num_bundles_received += 1;
        self.num_packets_received += packets as u64;
    }

    fn dropped(&mut self, reason: Refusal) {
        self.num_bundles_dropped += 1;
        *match reason {
            Refusal::EmptyBatch => &mut self.num_bundles_dropped_empty_batch,
            Refusal::ContainerFull => &mut self.num_bundles_dropped_container_full,
            Refusal::PacketMarkedDiscard => &mut self.num_bundles_dropped_packet_marked_discard,
            Refusal::PacketFilterError => &mut self.num_bundles_dropped_packet_filter_error,
            Refusal::BundleTooLarge => &mut self.num_bundles_dropped_bundle_too_large,
            Refusal::DuplicateTransaction => &mut self.num_bundles_dropped_duplicate_transaction,
        } += 1;
    }
}

pub struct Scheduler {
    allocator: Allocator,
    workers: Vec<ClientWorkerSession>,
    checks: ClientCheckWorkerSession,
    /// The transaction workers' locks; bundles run on the last worker, outside them.
    locks: ThreadAwareAccountLocks,
    in_flight: Vec<VecDeque<Batch>>,
    in_flight_cus: Vec<u64>,
    in_flight_transactions: Vec<usize>,
    building: Vec<Building>,
    unchecked: Vec<Item>,
    unchecked_bundles: VecDeque<Item>,
    checking: AHashMap<usize, Checking>,
    items: AHashMap<u64, Item>,
    /// Highest priority last, then the earliest admitted, as Agave orders its
    /// container.
    priority_queue: BTreeSet<(u64, Reverse<u64>, u64)>,
    /// Over a block limit: out of the queue until the bank changes, as Agave's
    /// container held them, so they neither take scans nor get evicted.
    held: Vec<(u64, Reverse<u64>, u64)>,
    /// The last transaction rechecked; the sweep goes on below it.
    recheck_cursor: Option<(u64, Reverse<u64>, u64)>,
    rechecking: AHashSet<u64>,
    /// Agave's `nonces_in_use`, by queue key.
    nonces: AHashMap<Pubkey, (u64, Reverse<u64>, u64)>,
    /// The first signature of each transaction in the TPU lane: sigverify's
    /// deduper ran block engine packets with TPU ones.
    signatures: AHashSet<[u8; 64]>,
    bundles: VecDeque<Item>,
    /// The accounts of the bundle window, write winning.
    reserved: AHashMap<Pubkey, bool>,
    /// Transactions of the bundles held, as `BundleStorage` counted them.
    bundle_transactions: usize,
    next_seq: u64,
    next_admitted: u64,
    progress: Option<ProgressMessage>,
    led_slot: Option<u64>,
    /// The bank transactions are scheduled for: Agave moves to a new one only
    /// once the old one's batches are back.
    scheduling_bank: Option<Bank>,
    fill_time_ms: Option<u64>,
    pacer: Option<Pacer>,
    /// CUs landed since the last progress message, which its remaining CUs miss.
    landed_cus: u64,
    /// CUs landed on the led bank: a progress message read before they landed
    /// misses them too.
    bank_landed_cus: u64,
    /// The slot whose tip crank is to be built.
    crank_asked: Option<u64>,
    /// The led bank's tip crank bundles still to run, in order.
    crank: VecDeque<Item>,
    /// The bank of the crank bundle on the bundle worker.
    cranking: Option<Bank>,
    /// The led bank's crank is the init bundle alone.
    init_only: bool,
    /// The slot whose tip crank answer had no bundles left to run: its bundles run.
    lane_open: Option<u64>,
    /// Header-writable keys the validator locks read-only; every reserved key is
    /// active on this base whatever the features.
    reserved_keys: HashSet<Pubkey>,
    filter_keys: HashSet<Pubkey>,
    dirty: bool,
    wake_at: Option<Instant>,
    stats: BundleStats,
    reported_at: Instant,
    warned_slot: Option<u64>,
}

impl Scheduler {
    pub fn new(
        allocator: Allocator,
        workers: Vec<ClientWorkerSession>,
        checks: ClientCheckWorkerSession,
        fill_time_ms: Option<u64>,
        filter_keys: HashSet<Pubkey>,
    ) -> Self {
        let count = workers.len();
        Self {
            allocator,
            workers,
            checks,
            locks: ThreadAwareAccountLocks::new(count.saturating_sub(1)),
            in_flight: (0..count).map(|_| VecDeque::new()).collect(),
            in_flight_cus: vec![0; count],
            in_flight_transactions: vec![0; count],
            building: (1..count).map(|_| Building::default()).collect(),
            unchecked: Vec::new(),
            unchecked_bundles: VecDeque::new(),
            checking: AHashMap::default(),
            items: AHashMap::default(),
            priority_queue: BTreeSet::new(),
            held: Vec::new(),
            recheck_cursor: None,
            rechecking: AHashSet::default(),
            nonces: AHashMap::default(),
            signatures: AHashSet::default(),
            bundles: VecDeque::new(),
            reserved: AHashMap::default(),
            bundle_transactions: 0,
            next_seq: 0,
            next_admitted: 0,
            progress: None,
            led_slot: None,
            scheduling_bank: None,
            fill_time_ms,
            pacer: None,
            landed_cus: 0,
            bank_landed_cus: 0,
            crank_asked: None,
            crank: VecDeque::new(),
            cranking: None,
            init_only: false,
            lane_open: None,
            reserved_keys: ReservedAccountKeys::new_all_activated().active,
            filter_keys,
            dirty: false,
            wake_at: None,
            stats: BundleStats::default(),
            reported_at: Instant::now(),
            warned_slot: None,
        }
    }

    pub fn idle(&self) -> bool {
        // Between leader slots a recheck is nearly always in flight.
        self.led_slot.is_none()
            && self
                .checking
                .values()
                .all(|checking| matches!(checking, Checking::Recheck(_)))
            && self.in_flight.iter().all(VecDeque::is_empty)
    }

    pub fn on_progress(&mut self, progress: ProgressMessage, now: Instant) {
        let led_slot = (progress.leader_state == LEADER_READY).then_some(progress.current_slot);
        // A bank replaced in its slot has another parent, so another blockhash.
        let new_bank = led_slot.is_some()
            && (led_slot != self.led_slot
                || self
                    .progress
                    .is_some_and(|last| last.latest_blockhash != progress.latest_blockhash));
        if new_bank || led_slot != self.led_slot {
            self.dirty = true;
            self.led_slot = led_slot;
            // Built on its bank, a crank never runs on another, and another
            // bank runs no bundle before its own crank.
            let crank: Vec<Item> = self.crank.drain(..).collect();
            crank.iter().for_each(|item| self.free_item(item));
            self.crank_asked = led_slot;
            self.lane_open = None;
        }
        if new_bank {
            self.pacer = Some(Pacer::new(&progress, now, self.fill_time_ms));
            self.bank_landed_cus = 0;
        }
        self.progress = Some(progress);
        self.landed_cus = 0;
        // Agave's Forward decision: what waits is dropped, what runs finishes.
        if leader_far(&progress) {
            let bundles: Vec<Item> = self
                .bundles
                .drain(..)
                .chain(self.unchecked_bundles.drain(..))
                .collect();
            self.stats.num_bundles_cleared += bundles.len() as u64;
            let transactions = self.items.drain().map(|(_, item)| item);
            let dropped: Vec<Item> = bundles
                .into_iter()
                .chain(transactions)
                .chain(self.unchecked.drain(..))
                .collect();
            self.priority_queue.clear();
            self.held.clear();
            dropped.iter().for_each(|item| self.release(item));
        }
        self.maybe_transition(now);
    }

    /// Agave's `update_scheduling_bank`: a new bank, or none, is taken once no
    /// transaction batch runs on the old one; held transactions return and
    /// pacing starts then.
    fn maybe_transition(&mut self, now: Instant) {
        let bank = self.bank();
        let in_flight = self.in_flight[..self.building.len()]
            .iter()
            .any(|batches| !batches.is_empty());
        if self.scheduling_bank == bank || in_flight {
            return;
        }
        self.scheduling_bank = bank;
        self.priority_queue.extend(self.held.drain(..));
        if let Some(pacer) = self.pacer.as_mut() {
            pacer.start = now;
        }
        self.dirty = true;
    }

    fn bank(&self) -> Option<Bank> {
        let progress = self.progress?;
        Some((self.led_slot?, progress.epoch, progress.latest_blockhash))
    }

    pub fn crank_wanted(&self) -> Option<Bank> {
        self.bank()
            .filter(|(slot, ..)| self.crank_asked == Some(*slot))
    }

    /// The tip crank for `bank`; `None` keeps bundles off its slot. An answer
    /// for a bank no longer wanted is dropped, so a bank replaced in its slot
    /// waits for its own.
    pub fn on_crank(&mut self, bank @ (slot, ..): Bank, crank: Option<Crank>) {
        if self.crank_wanted() != Some(bank) {
            return;
        }
        self.crank_asked = None;
        let Some(Crank { bundles, init_only }) = crank else {
            return;
        };
        self.init_only = init_only;
        for bundle in bundles {
            let Some(item) = self.crank_bundle(&bundle) else {
                warn!("no bundles in slot {slot}: the tip crank does not fit or parse");
                let crank: Vec<Item> = self.crank.drain(..).collect();
                crank.iter().for_each(|item| self.free_item(item));
                return;
            };
            self.crank.push_back(item);
        }
        if self.crank.is_empty() {
            self.lane_open = Some(slot);
        }
        self.dirty = true;
    }

    fn crank_bundle(&mut self, transactions: &[Vec<u8>]) -> Option<Item> {
        // Not verified: built and signed here.
        let mut item = self.copy_in_bundle(transactions.iter().map(Vec::as_slice))?;
        let mut locks = Locks::new();
        for region in &item.regions {
            let view = SanitizedTransactionView::try_new_sanitized(self.bytes(*region))
                .and_then(|view| ResolvedTransactionView::try_new(view, None, &self.reserved_keys));
            let Ok(view) = view else {
                self.free_item(&item);
                return None;
            };
            add_locks(&mut locks, &view);
        }
        item.locks = locks;
        Some(item)
    }

    fn forwarding(&self) -> bool {
        self.progress.as_ref().is_some_and(leader_far)
    }

    pub fn on_tpu(&mut self, message: TpuToPackMessage) {
        let region = message.transaction;
        let signature = first_signature(self.bytes(region));
        if self.forwarding()
            || self.unchecked.len() >= MAX_UNCHECKED
            || !self.signatures.insert(signature)
        {
            self.free(region.offset);
            return;
        }
        let item = self.item(vec![region], None);
        self.unchecked.push(item);
    }

    pub fn on_block_engine(&mut self, received: Received) {
        match received {
            Received::Packet(transaction) => {
                let signature = first_signature(transaction.bytes());
                if self.forwarding()
                    || self.unchecked.len() >= MAX_UNCHECKED
                    || self.signatures.contains(&signature)
                {
                    return;
                }
                let Some(region) = self.copy_in(transaction.bytes()) else {
                    return self.warn_unallocated();
                };
                self.signatures.insert(signature);
                let item = self.item(vec![region], None);
                self.unchecked.push(item);
            }
            Received::Bundle(members) => {
                self.stats.received(members.len());
                self.on_bundle(&members);
            }
            Received::Refused { packets, reason } => {
                self.stats.received(packets);
                self.stats.dropped(reason);
            }
        }
    }

    fn on_bundle(&mut self, members: &[Verified]) {
        if self.bundle_transactions.saturating_add(members.len()) > MAX_BUNDLE_TRANSACTIONS {
            return self.stats.dropped(Refusal::ContainerFull);
        }
        if self.forwarding() {
            self.stats.num_bundles_cleared += 1;
            return;
        }
        self.allocator.clean_remote_frees();
        let Some(item) = self.copy_in_bundle(members.iter().map(Verified::bytes)) else {
            self.warn_unallocated();
            return self.stats.dropped(Refusal::ContainerFull);
        };
        self.bundle_transactions = self.bundle_transactions.saturating_add(item.regions.len());
        self.unchecked_bundles.push_back(item);
    }

    fn copy_in_bundle<'a>(
        &mut self,
        members: impl ExactSizeIterator<Item = &'a [u8]>,
    ) -> Option<Item> {
        let count = members.len();
        let regions: Vec<Region> = members.map_while(|member| self.copy_in(member)).collect();
        let array = (regions.len() == count).then(|| self.array(&regions));
        let Some(Some(array)) = array else {
            regions.iter().for_each(|region| self.free(region.offset));
            return None;
        };
        Some(self.item(regions, Some(array)))
    }

    /// Once a slot: dropping work for want of shared memory can repeat every poll.
    fn warn_unallocated(&mut self) {
        let slot = Some(self.progress.map_or(0, |progress| progress.current_slot));
        if self.warned_slot != slot {
            warn!("dropping transactions: shared memory is full");
            self.warned_slot = slot;
        }
    }

    fn item(&mut self, regions: Vec<Region>, bundle: Option<usize>) -> Item {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        Item {
            seq,
            admitted: 0,
            regions,
            bundle,
            nonce: None,
            locks: Locks::new(),
            priority: 0,
            cost: 0,
            not_before: None,
            after_slot: None,
            in_use_since: None,
        }
    }

    pub fn send_checks(&mut self) {
        while self.checking.len() < CHECKS_IN_FLIGHT {
            let Some(item) = self.unchecked_bundles.pop_front() else {
                break;
            };
            let array = item.bundle.expect("a bundle has a region array");
            if !self.send_check(array, item.regions.len(), BUNDLE_CHECK_FLAGS) {
                self.unchecked_bundles.push_front(item);
                return;
            }
            self.checking.insert(array, Checking::Bundle(item));
        }
        while self.checking.len() < CHECKS_IN_FLIGHT && !self.unchecked.is_empty() {
            let take = self.unchecked.len().min(CHECK_BATCH);
            let regions: Vec<Region> = self.unchecked[..take]
                .iter()
                .map(|item| item.regions[0])
                .collect();
            let Some(array) = self.array(&regions) else {
                let dropped: Vec<Item> = self.unchecked.drain(..take).collect();
                dropped.iter().for_each(|item| self.release(item));
                self.warn_unallocated();
                continue;
            };
            if !self.send_check(array, take, CHECK_FLAGS) {
                self.free(array);
                return;
            }
            let items = self.unchecked.drain(..take).collect();
            self.checking.insert(array, Checking::Transactions(items));
        }
        if self.led_slot.is_none() && self.rechecking.is_empty() {
            self.recheck();
        }
    }

    /// Agave's `incremental_recheck`: the next chunk down the queue, wrapping
    /// to the top after the last.
    fn recheck(&mut self) {
        let below = self
            .recheck_cursor
            .map_or(Bound::Unbounded, Bound::Excluded);
        let chunk: Vec<_> = self
            .priority_queue
            .range((Bound::Unbounded, below))
            .rev()
            .take(RECHECK_CHUNK)
            .copied()
            .collect();
        for keys in chunk.chunks(CHECK_BATCH) {
            if self.checking.len() >= CHECKS_IN_FLIGHT {
                return;
            }
            let regions: Vec<Region> = keys
                .iter()
                .map(|(.., seq)| self.items[seq].regions[0])
                .collect();
            let Some(array) = self.array(&regions) else {
                return self.warn_unallocated();
            };
            if !self.send_check(array, keys.len(), RECHECK_FLAGS) {
                return self.free(array);
            }
            let items = keys
                .iter()
                .map(|key @ (.., seq)| {
                    self.priority_queue.remove(key);
                    self.items.remove(seq).expect("a queued transaction")
                })
                .collect();
            self.checking.insert(array, Checking::Recheck(items));
            self.rechecking.extend(keys.iter().map(|(.., seq)| *seq));
            self.recheck_cursor = keys.last().copied();
        }
        if chunk.len() < RECHECK_CHUNK {
            self.recheck_cursor = None;
        }
    }

    fn send_check(&mut self, array: usize, count: usize, flags: u16) -> bool {
        let message = PackToCheckWorkerMessage {
            flags,
            batch: SharableTransactionBatchRegion {
                num_transactions: u8::try_from(count).expect("at most 42 transactions"),
                transactions_offset: array,
            },
        };
        self.checks.pack_to_check_worker.try_write(message).is_ok()
    }

    pub fn poll_checks(&mut self) {
        while let Some(message) = self.checks.check_worker_to_pack.try_read() {
            self.on_check(message);
        }
    }

    fn on_check(&mut self, message: CheckWorkerToPackMessage) {
        let array = message.batch.transactions_offset;
        let checking = self.checking.remove(&array).expect("a check in flight");
        let responses = if message.processed_code == processed_codes::PROCESSED {
            self.take_check_responses(message.responses)
        } else {
            Vec::new()
        };
        match checking {
            Checking::Transactions(items) => {
                self.free(array);
                // Agave drops check results during a Forward decision.
                let forwarding = self.forwarding();
                for (index, mut item) in items.into_iter().enumerate() {
                    let admitted = responses
                        .get(index)
                        .and_then(|response| self.admit(&mut item, 0, response))
                        .filter(|_| !forwarding);
                    let Some((fee, cost, nonce)) = admitted else {
                        self.release(&item);
                        continue;
                    };
                    item.cost = cost;
                    item.priority = priority(fee, cost);
                    // Agave's `should_drop_nonce`.
                    let taken = nonce
                        .and_then(|address| self.nonces.get(&address))
                        .is_some_and(|key @ &(priority, _, seq)| {
                            priority >= item.priority
                                || !(self.priority_queue.contains(key)
                                    || self.rechecking.contains(&seq))
                        });
                    if taken {
                        self.release(&item);
                        continue;
                    }
                    item.admitted = self.next_admitted;
                    self.next_admitted = self.next_admitted.saturating_add(1);
                    let validated = responses[index].age_nonce_check_flags
                        & age_nonce_check_flags::VALIDATED_NONCE
                        != 0;
                    // Mapped before `queue`, so a capacity drop clears it.
                    if let Some(address) = nonce.filter(|_| validated) {
                        item.nonce = Some(address);
                        let key = (item.priority, Reverse(item.admitted), item.seq);
                        if let Some(evicted @ (.., seq)) = self.nonces.insert(address, key)
                            && self.priority_queue.remove(&evicted)
                        {
                            let evicted = self.items.remove(&seq).expect("a queued transaction");
                            self.release(&evicted);
                        }
                    }
                    self.queue(item);
                }
            }
            Checking::Recheck(items) => {
                self.free(array);
                let forwarding = self.forwarding();
                for (index, item) in items.into_iter().enumerate() {
                    self.rechecking.remove(&item.seq);
                    let evicted = item.nonce.is_some_and(|address| {
                        self.nonces
                            .get(&address)
                            .is_none_or(|&(.., seq)| seq != item.seq)
                    });
                    if forwarding || evicted || responses.get(index).is_some_and(stale) {
                        self.release(&item);
                    } else {
                        self.queue(item);
                    }
                }
            }
            Checking::Bundle(mut item) => {
                let mut admitted = responses.len() == item.regions.len();
                for (index, response) in responses.iter().enumerate() {
                    admitted &= self.admit(&mut item, index, response).is_some();
                }
                if admitted && self.forwarding() {
                    // BundleStage cleared its bundles on a Forward decision.
                    self.stats.num_bundles_cleared += 1;
                    self.release(&item);
                } else if admitted {
                    self.stats.newly_buffered_bundles_count += 1;
                    self.queue_bundle(item);
                } else {
                    debug!("dropped a bundle at its checks");
                    self.stats.dropped(Refusal::PacketFilterError);
                    self.release(&item);
                }
            }
        }
        self.dirty = true;
    }

    /// Agave's ingress: the member at `index` passes with its fee, cost and
    /// durable nonce, its accounts added to the item's locks. Frees the loaded
    /// addresses either way.
    fn admit(
        &self,
        item: &mut Item,
        index: usize,
        response: &CheckResponse,
    ) -> Option<(u64, u64, Option<Pubkey>)> {
        let mut loaded = self.take_loaded(response);
        let view =
            SanitizedTransactionView::try_new_sanitized(self.bytes(item.regions[index])).ok()?;
        let readonly =
            loaded.split_off(usize::from(view.total_writable_lookup_accounts()).min(loaded.len()));
        let loaded = LoadedAddresses {
            writable: loaded,
            readonly,
        };
        let view =
            ResolvedTransactionView::try_new(view, Some(loaded), &self.reserved_keys).ok()?;
        let keys = view.account_keys();
        if !passed(response) || keys.iter().any(|key| self.filter_keys.contains(key)) {
            return None;
        }
        add_locks(&mut item.locks, &view);
        let burned = response.transaction_fee.saturating_mul(BURN_PERCENT) / 100;
        let fee = response
            .transaction_fee
            .saturating_sub(burned)
            .saturating_add(response.prioritization_fee);
        Some((
            fee,
            response.estimated_cost_units,
            view.get_durable_nonce(true).copied(),
        ))
    }

    pub fn poll_workers(&mut self, now: Instant) {
        for worker in 0..self.workers.len() {
            while let Some(message) = self.workers[worker].worker_to_pack.try_read() {
                self.on_response(worker, message, now);
            }
        }
    }

    fn on_response(&mut self, worker: usize, message: ExecutionWorkerToPackMessage, now: Instant) {
        let batch = self.in_flight[worker]
            .pop_front()
            .expect("a response for a batch in flight");
        assert_eq!(
            batch.array, message.batch.transactions_offset,
            "worker {worker} answered out of order"
        );
        self.in_flight_cus[worker] = self.in_flight_cus[worker].saturating_sub(batch.cus);
        self.in_flight_transactions[worker] = self.in_flight_transactions[worker]
            .saturating_sub(batch.items.iter().map(|item| item.regions.len()).sum());
        let processed = message.processed_code == processed_codes::PROCESSED;
        let responses = if processed {
            self.take_responses(message.responses)
        } else {
            Vec::new()
        };
        let landed = responses
            .iter()
            .filter(|response| response.not_included_reason == reasons::NONE);
        for response in landed {
            self.landed_cus = self.landed_cus.saturating_add(response.cost_units);
            if self.led_slot == Some(response.execution_slot) {
                self.bank_landed_cus = self.bank_landed_cus.saturating_add(response.cost_units);
            }
        }
        let unprocessed = match message.processed_code {
            processed_codes::MAX_WORKING_SLOT_EXCEEDED => Outcome::Now,
            _ => Outcome::Dropped,
        };
        if worker == self.bundle_worker() {
            let item = batch
                .items
                .into_iter()
                .next()
                .expect("one bundle per batch");
            let outcome = if processed {
                bundle_outcome(&responses)
            } else {
                unprocessed
            };
            match self.cranking.take() {
                Some(bank) => self.settle_crank(item, outcome, now, bank),
                None => {
                    let slot = responses
                        .first()
                        .map_or(0, |response| response.execution_slot);
                    self.settle_bundle(item, outcome, now, slot);
                }
            }
        } else {
            self.free(batch.array);
            for (index, item) in batch.items.into_iter().enumerate() {
                self.locks.unlock_accounts(
                    item.locks.iter().map(|(key, writable)| (key, *writable)),
                    worker,
                );
                let response = responses.get(index);
                let outcome = match response {
                    Some(response) => outcome(response),
                    None if processed => Outcome::Dropped,
                    None => unprocessed,
                };
                match outcome {
                    Outcome::NextSlot
                        if self.led_slot == response.map(|response| response.execution_slot) =>
                    {
                        self.held
                            .push((item.priority, Reverse(item.admitted), item.seq));
                        self.items.insert(item.seq, item);
                    }
                    Outcome::Now | Outcome::NextSlot => self.queue(item),
                    _ => self.release(&item),
                }
            }
            self.maybe_transition(now);
        }
        self.dirty = true;
    }

    /// BundleStage kept a bundle through any number of retries, until it ran,
    /// failed or the leader slot was far.
    fn settle_bundle(&mut self, mut item: Item, outcome: Outcome, now: Instant, slot: u64) {
        if outcome != Outcome::InUse {
            item.in_use_since = None;
        }
        match outcome {
            Outcome::Landed => {
                self.stats.bundles_processed += 1;
                return self.release(&item);
            }
            Outcome::Dropped => {
                debug!("dropped a bundle at execution");
                self.stats.bundles_failed += 1;
                return self.release(&item);
            }
            Outcome::Unlockable => {
                self.stats.bundle_lock_errors += 1;
                return self.release(&item);
            }
            Outcome::Now => item.not_before = now.checked_add(RETRY_BACKOFF),
            Outcome::InUse => {
                let since = *item.in_use_since.get_or_insert(now);
                if now.duration_since(since) < MAX_BUNDLE_LOCK_WAIT {
                    item.not_before = now.checked_add(RETRY_BACKOFF);
                } else {
                    item.in_use_since = None;
                    item.after_slot = Some(slot);
                    self.stats.bundles_retried += 1;
                }
            }
            Outcome::NextSlot => {
                item.after_slot = Some(slot);
                self.stats.bundles_retried += 1;
            }
        }
        self.queue_bundle(item);
    }

    /// `handle_tip_programs`: retried until it lands or the slot ends; a failure bars the bundles.
    fn settle_crank(&mut self, mut item: Item, outcome: Outcome, now: Instant, bank: Bank) {
        if self.bank() != Some(bank) {
            return self.free_item(&item);
        }
        let (slot, ..) = bank;
        if outcome != Outcome::InUse {
            item.in_use_since = None;
        }
        let backoff = match outcome {
            Outcome::Now => Some(RETRY_BACKOFF),
            Outcome::InUse => Some(
                if now.duration_since(*item.in_use_since.get_or_insert(now)) < MAX_BUNDLE_LOCK_WAIT
                {
                    RETRY_BACKOFF
                } else {
                    CRANK_RETRY
                },
            ),
            Outcome::NextSlot => Some(CRANK_RETRY),
            _ => None,
        };
        if let Some(backoff) = backoff {
            item.not_before = now.checked_add(backoff);
            return self.crank.push_front(item);
        }
        self.free_item(&item);
        if outcome != Outcome::Landed {
            warn!("no bundles in slot {slot}: the tip crank failed");
            let crank: Vec<Item> = self.crank.drain(..).collect();
            crank.iter().for_each(|item| self.free_item(item));
        } else if self.crank.is_empty() && self.init_only {
            self.crank_asked = Some(slot);
        } else if self.crank.is_empty() {
            self.lane_open = Some(slot);
        }
    }

    /// Agave's container insert: when full, the lowest queued transaction goes,
    /// the newest among equals, which may be this one.
    fn queue(&mut self, item: Item) {
        self.priority_queue
            .insert((item.priority, Reverse(item.admitted), item.seq));
        self.items.insert(item.seq, item);
        let in_flight: usize = self.in_flight_transactions[..self.building.len()]
            .iter()
            .sum();
        let queued = self.items.len().saturating_add(self.rechecking.len());
        if queued.saturating_add(in_flight) > MAX_TRANSACTIONS {
            let (_, _, seq) = self
                .priority_queue
                .pop_first()
                .expect("a queued transaction");
            let item = self.items.remove(&seq).expect("a queued transaction");
            self.release(&item);
        }
    }

    fn queue_bundle(&mut self, item: Item) {
        let at = self.bundles.partition_point(|queued| queued.seq < item.seq);
        self.bundles.insert(at, item);
    }

    fn release(&mut self, item: &Item) {
        if item.bundle.is_some() {
            self.bundle_transactions = self.bundle_transactions.saturating_sub(item.regions.len());
        } else {
            let signature = first_signature(self.bytes(item.regions[0]));
            self.signatures.remove(&signature);
        }
        if let Some(address) = item.nonce
            && self
                .nonces
                .get(&address)
                .is_some_and(|&(.., seq)| seq == item.seq)
        {
            self.nonces.remove(&address);
        }
        self.free_item(item);
    }

    /// Frees an item's memory only: the crank is not counted with the bundles.
    fn free_item(&self, item: &Item) {
        let offsets = item.regions.iter().map(|region| region.offset);
        for offset in offsets.chain(item.bundle) {
            self.free(offset);
        }
    }

    pub fn maybe_dispatch(&mut self, now: Instant) {
        if self.wake_at.is_some_and(|at| now >= at) {
            self.wake_at = None;
            self.dirty = true;
        }
        if !self.dirty {
            return;
        }
        self.dirty = false;
        let (Some(slot), Some(progress), Some(pacer)) = (self.led_slot, self.progress, self.pacer)
        else {
            return;
        };
        if self.crank.is_empty() && self.bundles.is_empty() && self.priority_queue.is_empty() {
            return;
        }
        self.allocator.clean_remote_frees();
        self.schedule_bundles(slot, now);
        // Agave's recheck blocks its scheduler, so its first pass sees every
        // survivor.
        if self.scheduling_bank != self.bank() || !self.rechecking.is_empty() {
            return;
        }
        let remaining = progress
            .remaining_cost_units
            .saturating_sub(self.landed_cus)
            .min(pacer.limit.saturating_sub(self.bank_landed_cus));
        self.schedule_transactions(slot, pacer.budget(now, remaining));
        if let Some(at) = pacer
            .next_step(now)
            .filter(|_| !self.priority_queue.is_empty())
        {
            self.wake(at);
        }
    }

    fn wake(&mut self, at: Instant) {
        self.wake_at = Some(self.wake_at.map_or(at, |wake| wake.min(at)));
    }

    /// Every `REPORT_INTERVAL` with data, as BundleStage reported.
    pub fn maybe_report(&mut self, now: Instant) {
        if now.duration_since(self.reported_at) < REPORT_INTERVAL {
            return;
        }
        self.reported_at = now;
        let slot = self.progress.map_or(0, |progress| progress.current_slot);
        let parked = self
            .bundles
            .iter()
            .filter(|item| item.after_slot.is_some_and(|after| after >= slot))
            .count();
        let mut stats = std::mem::take(&mut self.stats);
        stats.current_buffered_bundles_count = Saturating(
            self.unchecked_bundles
                .len()
                .saturating_add(self.bundles.len())
                .saturating_sub(parked) as u64,
        );
        stats.current_buffered_packets_count = Saturating(self.bundle_transactions as u64);
        stats.cost_model_buffered_bundles_count = Saturating(parked as u64);
        if stats == BundleStats::default() {
            return;
        }
        datapoint_info!(
            "bundle_stage-loop_stats",
            ("num_bundles_received", stats.num_bundles_received.0, i64),
            ("num_packets_received", stats.num_packets_received.0, i64),
            (
                "newly_buffered_bundles_count",
                stats.newly_buffered_bundles_count.0,
                i64
            ),
            (
                "current_buffered_bundles_count",
                stats.current_buffered_bundles_count.0,
                i64
            ),
            (
                "current_buffered_packets_count",
                stats.current_buffered_packets_count.0,
                i64
            ),
            (
                "cost_model_buffered_bundles_count",
                stats.cost_model_buffered_bundles_count.0,
                i64
            ),
            ("num_bundles_dropped", stats.num_bundles_dropped.0, i64),
            ("num_bundles_cleared", stats.num_bundles_cleared.0, i64),
            (
                "num_bundles_dropped_empty_batch",
                stats.num_bundles_dropped_empty_batch.0,
                i64
            ),
            (
                "num_bundles_dropped_container_full",
                stats.num_bundles_dropped_container_full.0,
                i64
            ),
            (
                "num_bundles_dropped_packet_marked_discard",
                stats.num_bundles_dropped_packet_marked_discard.0,
                i64
            ),
            (
                "num_bundles_dropped_packet_filter_error",
                stats.num_bundles_dropped_packet_filter_error.0,
                i64
            ),
            (
                "num_bundles_dropped_bundle_too_large",
                stats.num_bundles_dropped_bundle_too_large.0,
                i64
            ),
            (
                "num_bundles_dropped_duplicate_transaction",
                stats.num_bundles_dropped_duplicate_transaction.0,
                i64
            ),
            ("bundle_lock_errors", stats.bundle_lock_errors.0, i64),
            ("bundles_processed", stats.bundles_processed.0, i64),
            ("bundles_failed", stats.bundles_failed.0, i64),
            ("bundles_retried", stats.bundles_retried.0, i64),
        );
    }

    /// BundleStage's loop: the crank, then one bundle at a time with the next ten pre-locked.
    fn schedule_bundles(&mut self, slot: u64, now: Instant) {
        let worker = self.bundle_worker();
        // Checks finish out of order; BundleStage took bundles in arrival order.
        let checking = self
            .checking
            .values()
            .filter_map(|checking| match checking {
                Checking::Bundle(item) => Some(item.seq),
                Checking::Transactions(_) | Checking::Recheck(_) => None,
            });
        let unchecked = self
            .unchecked_bundles
            .front()
            .map(|item| item.seq)
            .into_iter()
            .chain(checking)
            .min();
        let eligible = |item: &&Item| {
            item.after_slot.is_none_or(|after| after < slot)
                && unchecked.is_none_or(|unchecked| item.seq < unchecked)
        };
        let open = self.lane_open == Some(slot);
        self.reserved.clear();
        let running = self.in_flight[worker].iter().map(|batch| &batch.items[0]);
        let window = self.bundles.iter().filter(|item| open && eligible(item));
        for item in running.chain(&self.crank).chain(window).take(BUNDLE_WINDOW) {
            reserve(&mut self.reserved, &item.locks);
        }
        if !self.in_flight[worker].is_empty() {
            return;
        }
        let crank = !self.crank.is_empty();
        let at = if crank {
            Some(0)
        } else {
            self.bundles.iter().position(|item| open && eligible(&item))
        };
        let Some(at) = at else {
            return;
        };
        let queue = if crank { &self.crank } else { &self.bundles };
        if let Some(when) = queue[at].not_before.filter(|when| *when > now) {
            return self.wake(when);
        }
        let item = if crank {
            self.crank.pop_front()
        } else {
            self.bundles.remove(at)
        }
        .expect("a bundle to run");
        self.cranking = self.bank().filter(|_| crank);
        let array = item.bundle.expect("a bundle has a region array");
        self.send(
            worker,
            Batch {
                items: vec![item],
                array,
                cus: 0,
            },
            BUNDLE_FLAGS,
            slot,
        );
    }

    /// Agave's `GreedyScheduler::schedule` on every worker but the bundles' one.
    fn schedule_transactions(&mut self, slot: u64, budget: u64) {
        let workers = self.building.len();
        let target = TARGET_SCHEDULED_CUS
            .checked_div(workers as u64)
            .unwrap_or(0);
        let mut budget = budget.saturating_sub(self.in_flight_cus[..workers].iter().sum());
        let mut schedulable = ThreadSet::any(workers);
        self.close_full(&mut schedulable, target);
        let mut unschedulable = Vec::new();
        let mut scanned = 0;
        while budget > 0 && scanned < MAX_SCANNED_PER_PASS && !schedulable.is_empty() {
            let Some(entry @ (_, _, seq)) = self.priority_queue.pop_last() else {
                break;
            };
            scanned = scanned.saturating_add(1);
            let item = &self.items[&seq];
            if conflicts(&self.reserved, &item.locks) {
                unschedulable.push(entry);
                continue;
            }
            let locked = self.locks.try_lock_accounts(
                item.locks.iter().map(|(key, writable)| (key, *writable)),
                schedulable,
                |threads| {
                    least_loaded(
                        threads,
                        &self.building,
                        &self.in_flight_cus,
                        &self.in_flight_transactions,
                    )
                },
            );
            let Ok(worker) = locked else {
                unschedulable.push(entry);
                continue;
            };
            let item = self.items.remove(&seq).expect("a queued transaction");
            let bytes = item.regions[0].length as usize;
            if self.building[worker].bytes.saturating_add(bytes) > BATCH_BYTES {
                self.send_batches(slot);
            }
            budget = budget.saturating_sub(item.cost);
            let building = &mut self.building[worker];
            building.bytes = building.bytes.saturating_add(bytes);
            building.cus = building.cus.saturating_add(item.cost);
            building.items.push(item);
            if building.items.len() >= BATCH_TRANSACTIONS || building.bytes >= BATCH_BYTES {
                self.send_batches(slot);
            }
            self.close_full(&mut schedulable, target);
        }
        self.send_batches(slot);
        self.priority_queue.extend(unschedulable);
    }

    /// Agave drops a worker from the pass at its CU target or with a full queue.
    /// One slot stays spare: a worker leaves the pass with a batch still to send.
    fn close_full(&self, schedulable: &mut ThreadSet, target: u64) {
        for worker in schedulable.contained_threads_iter() {
            let queue = &self.workers[worker].pack_to_worker;
            if queue.len().saturating_add(1) >= queue.capacity()
                || self.in_flight_cus[worker].saturating_add(self.building[worker].cus) >= target
            {
                schedulable.remove(worker);
            }
        }
    }

    fn send_batches(&mut self, slot: u64) {
        for worker in 0..self.building.len() {
            let building = std::mem::take(&mut self.building[worker]);
            if building.items.is_empty() {
                continue;
            }
            let regions: Vec<Region> = building.items.iter().map(|item| item.regions[0]).collect();
            let Some(array) = self.array(&regions) else {
                for item in &building.items {
                    self.locks.unlock_accounts(
                        item.locks.iter().map(|(key, writable)| (key, *writable)),
                        worker,
                    );
                    self.release(item);
                }
                self.warn_unallocated();
                continue;
            };
            let batch = Batch {
                items: building.items,
                array,
                cus: building.cus,
            };
            self.send(worker, batch, 0, slot);
        }
    }

    fn send(&mut self, worker: usize, batch: Batch, flags: u16, slot: u64) {
        let transactions: usize = batch.items.iter().map(|item| item.regions.len()).sum();
        let message = PackToExecutionWorkerMessage {
            flags,
            max_working_slot: slot,
            batch: SharableTransactionBatchRegion {
                num_transactions: u8::try_from(transactions).expect("at most 64 transactions"),
                transactions_offset: batch.array,
            },
        };
        self.workers[worker]
            .pack_to_worker
            .try_write(message)
            .expect(
                "room in the worker's queue: full ones leave the pass, bundles run one at a time",
            );
        self.in_flight_cus[worker] = self.in_flight_cus[worker].saturating_add(batch.cus);
        self.in_flight_transactions[worker] =
            self.in_flight_transactions[worker].saturating_add(transactions);
        self.in_flight[worker].push_back(batch);
    }

    fn bundle_worker(&self) -> usize {
        self.workers.len().saturating_sub(1)
    }

    fn bytes(&self, region: Region) -> &[u8] {
        // SAFETY: regions come from the validator or `copy_in` and stay valid until
        // freed, once.
        unsafe {
            std::slice::from_raw_parts(
                self.allocator.ptr_from_offset(region.offset).as_ptr(),
                region.length as usize,
            )
        }
    }

    fn copy_in(&self, bytes: &[u8]) -> Option<Region> {
        let length = u32::try_from(bytes.len()).ok()?;
        let pointer = self.allocator.allocate(length)?;
        // SAFETY: a fresh allocation of `length` bytes.
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), pointer.as_ptr(), bytes.len()) };
        // SAFETY: allocated by this allocator.
        let offset = unsafe { self.allocator.offset(pointer) };
        Some(Region { offset, length })
    }

    fn array(&self, regions: &[Region]) -> Option<usize> {
        let size = u32::try_from(std::mem::size_of_val(regions)).ok()?;
        let pointer = self.allocator.allocate(size)?;
        // SAFETY: a fresh allocation sized for `regions`, aligned like every
        // allocation.
        unsafe {
            std::ptr::copy_nonoverlapping(
                regions.as_ptr(),
                pointer.cast::<Region>().as_ptr(),
                regions.len(),
            );
        }
        // SAFETY: allocated by this allocator.
        Some(unsafe { self.allocator.offset(pointer) })
    }

    fn take_check_responses(&self, region: CheckResponseRegion) -> Vec<CheckResponse> {
        if region.num_transaction_responses == 0 {
            return Vec::new();
        }
        // SAFETY: the check worker wrote these responses and hands them over.
        let responses = unsafe {
            CheckResponsesPtr::from_transaction_response_region(&region, &self.allocator)
        };
        let copied = responses.iter().copied().collect();
        // SAFETY: this process owns them now and frees them once.
        unsafe { responses.free(&self.allocator) };
        copied
    }

    fn take_responses(&self, region: ExecutionResponseRegion) -> Vec<ExecutionResponse> {
        if region.num_transaction_responses == 0 {
            return Vec::new();
        }
        // SAFETY: the worker wrote these responses and hands them over.
        let responses = unsafe {
            ExecutionResponsesPtr::from_transaction_response_region(&region, &self.allocator)
        };
        let copied = responses.iter().copied().collect();
        // SAFETY: this process owns them now and frees them once.
        unsafe { responses.free(&self.allocator) };
        copied
    }

    /// A check response's loaded addresses, writable ones first; frees them.
    fn take_loaded(&self, response: &CheckResponse) -> Vec<Pubkey> {
        if response.resolved_pubkeys.num_pubkeys == 0 {
            return Vec::new();
        }
        // SAFETY: the check worker allocated these addresses and hands them over.
        let pubkeys = unsafe {
            PubkeysPtr::from_sharable_pubkeys(&response.resolved_pubkeys, &self.allocator)
        };
        let loaded = pubkeys.as_slice().to_vec();
        // SAFETY: this process owns them now and frees them once.
        unsafe { pubkeys.free(&self.allocator) };
        loaded
    }

    fn free(&self, offset: usize) {
        // SAFETY: every offset freed here was handed to this process and is freed once.
        unsafe { self.allocator.free_offset(offset) };
    }
}

/// Agave's ingress verdict on what was asked of the check worker.
fn passed(response: &CheckResponse) -> bool {
    let age_nonce = response.age_nonce_check_flags;
    response.parsing_and_sanitization_flags & parsing_and_sanitization_flags::FAILED == 0
        && response.resolve_flags & (resolve_flags::PERFORMED | resolve_flags::FAILED)
            == resolve_flags::PERFORMED
        && response.scheduling_details_flags
            & (scheduling_details_flags::PERFORMED | scheduling_details_flags::FAILED)
            == scheduling_details_flags::PERFORMED
        && (age_nonce & age_nonce_check_flags::REQUESTED == 0
            || age_nonce
                & (age_nonce_check_flags::PERFORMED
                    | age_nonce_check_flags::TOO_OLD
                    | age_nonce_check_flags::INVALID_NONCE
                    | age_nonce_check_flags::UNSUPPORTED_VERSION)
                == age_nonce_check_flags::PERFORMED)
        && (response.fee_payer_balance_flags & fee_payer_balance_flags::PERFORMED == 0
            || pays_fee(
                response.fee_payer_balance,
                response
                    .transaction_fee
                    .saturating_add(response.prioritization_fee),
            ))
}

/// `validate_fee_payer`: a funded payer is left empty or rent-exempt; no fee
/// leaves it as it was.
fn pays_fee(balance: u64, fee: u64) -> bool {
    balance != 0
        && balance
            .checked_sub(fee)
            .is_some_and(|left| left == 0 || left >= RENT_EXEMPT_PAYER || fee == 0)
}

/// Legacy and v0 transactions lead with their signatures, v1 ones end with
/// them.
fn first_signature(transaction: &[u8]) -> [u8; 64] {
    UnsanitizedTransactionView::try_new_unsanitized(transaction)
        .ok()
        .and_then(|view| view.signatures().first().copied())
        .map_or([0; 64], Into::into)
}

/// What fails Agave's recheck: too old, an invalid nonce, or already processed.
fn stale(response: &CheckResponse) -> bool {
    response.age_nonce_check_flags
        & (age_nonce_check_flags::TOO_OLD
            | age_nonce_check_flags::INVALID_NONCE
            | age_nonce_check_flags::UNSUPPORTED_VERSION)
        != 0
        || response.status_cache_check_flags & status_cache_check_flags::ALREADY_PROCESSED != 0
}

/// Agave's `calculate_priority_and_cost`: reward per cost, scaled.
fn priority(reward: u64, cost: u64) -> u64 {
    reward
        .saturating_mul(1_000_000)
        .checked_div(cost.saturating_add(1))
        .unwrap_or(0)
}

/// Agave's `select_thread`: the least CUs, then the fewest transactions.
fn least_loaded(
    threads: ThreadSet,
    building: &[Building],
    in_flight_cus: &[u64],
    in_flight_transactions: &[usize],
) -> ThreadId {
    threads
        .contained_threads_iter()
        .min_by_key(|&worker| {
            (
                building[worker].cus.saturating_add(in_flight_cus[worker]),
                building[worker]
                    .items
                    .len()
                    .saturating_add(in_flight_transactions[worker]),
            )
        })
        .expect("a lock taken on some thread")
}

/// The account locks stock's greedy scheduler takes.
fn add_locks(locks: &mut Locks, view: &ResolvedTransactionView<&[u8]>) {
    for (at, key) in view.account_keys().iter().enumerate() {
        locks.push((*key, view.is_writable(at)));
    }
}

fn conflicts(reserved: &AHashMap<Pubkey, bool>, locks: &Locks) -> bool {
    locks.iter().any(|(key, writable)| {
        reserved
            .get(key)
            .is_some_and(|reserved_writable| *writable || *reserved_writable)
    })
}

fn reserve(reserved: &mut AHashMap<Pubkey, bool>, locks: &Locks) {
    for (key, writable) in locks {
        *reserved.entry(*key).or_default() |= *writable;
    }
}

/// BundleStage's Forward decision: no leader slot known, or it is past or far.
fn leader_far(progress: &ProgressMessage) -> bool {
    progress.leader_state == NOT_LEADER
        && (progress.current_slot > progress.leader_range_end
            || progress
                .next_leader_slot
                .saturating_sub(progress.current_slot)
                >= HOLD_SLOTS)
}

fn throttled(reason: u8) -> bool {
    matches!(
        reason,
        reasons::WOULD_EXCEED_MAX_BLOCK_COST_LIMIT
            | reasons::WOULD_EXCEED_MAX_ACCOUNT_COST_LIMIT
            | reasons::WOULD_EXCEED_ACCOUNT_DATA_BLOCK_LIMIT
            | reasons::WOULD_EXCEED_MAX_VOTE_COST_LIMIT
            | reasons::WOULD_EXCEED_ACCOUNT_DATA_TOTAL_LIMIT
    )
}

/// Agave's retryable lock results; `BANK_NOT_AVAILABLE` is a failed record.
fn outcome(response: &ExecutionResponse) -> Outcome {
    match response.not_included_reason {
        reasons::NONE => Outcome::Landed,
        reasons::ACCOUNT_IN_USE | reasons::BANK_NOT_AVAILABLE => Outcome::Now,
        reasons::WOULD_EXCEED_MAX_BLOCK_COST_LIMIT
        | reasons::WOULD_EXCEED_MAX_VOTE_COST_LIMIT
        | reasons::WOULD_EXCEED_MAX_ACCOUNT_COST_LIMIT
        | reasons::WOULD_EXCEED_ACCOUNT_DATA_BLOCK_LIMIT => Outcome::NextSlot,
        _ => Outcome::Dropped,
    }
}

/// BundleStage's `to_bundle_result`, any member deciding. `BANK_NOT_AVAILABLE` with a slot
/// is a failed record, parked as BundleStage did; without one, no active bank.
fn bundle_outcome(responses: &[ExecutionResponse]) -> Outcome {
    let any = |matches: fn(u8) -> bool| {
        responses
            .iter()
            .any(|response| matches(response.not_included_reason))
    };
    if !responses.is_empty() && !any(|reason| reason != reasons::NONE) {
        Outcome::Landed
    } else if any(throttled) {
        Outcome::NextSlot
    } else if any(|reason| reason == reasons::ACCOUNT_IN_USE) {
        Outcome::InUse
    } else if any(|reason| reason == reasons::BANK_NOT_AVAILABLE) {
        match responses[0].execution_slot {
            0 => Outcome::Now,
            _ => Outcome::NextSlot,
        }
    } else if any(|reason| {
        matches!(
            reason,
            reasons::TOO_MANY_ACCOUNT_LOCKS | reasons::ACCOUNT_LOADED_TWICE
        )
    }) {
        Outcome::Unlockable
    } else {
        Outcome::Dropped
    }
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
mod tests {
    use {
        super::*,
        crate::block_engine::{
            admit_bundle,
            tests::{packet, transaction, v1},
            verify,
        },
        agave_scheduler_bindings::{
            LEADER_STARTING, SharablePubkeys, worker_message_types::execution_statuses,
        },
        agave_scheduler_handshake::{
            AgaveSession, ClientLogon, ClientSession, setup_local_session,
        },
        agave_scheduling_utils::{
            responses_region::{execution_responses_from_iter, resolve_responses_from_iter},
            transaction_ptr::TransactionPtrBatch,
        },
        solana_keypair::{Keypair, Signer},
        solana_sdk_ids::system_program,
    };

    const SLOT: u64 = 10;
    /// After two transaction workers.
    const BUNDLE_WORKER: usize = 2;

    fn session() -> (Scheduler, AgaveSession) {
        // Shared queues under 1024 entries do not fit macOS's 16 KiB pages.
        let (agave, client) = setup_local_session(ClientLogon {
            worker_count: 3,
            check_worker_count: 1,
            simulate_worker_count: 0,
            allocator_size: 64 * 1024 * 1024,
            allocator_handles: 1,
            tpu_to_pack_capacity: 1024,
            progress_tracker_capacity: 1024,
            pack_to_worker_capacity: 1024,
            worker_to_pack_capacity: 1024,
            pack_to_check_worker_capacity: 1024,
            check_worker_to_pack_capacity: 1024,
            pack_to_simulate_worker_capacity: 0,
            simulate_worker_to_pack_capacity: 0,
        })
        .unwrap();
        let ClientSession {
            allocator,
            workers,
            check_workers,
            ..
        } = client;
        (
            Scheduler::new(
                allocator,
                workers,
                check_workers.unwrap(),
                Some(FILL_TIME_MS),
                HashSet::new(),
            ),
            agave,
        )
    }

    fn progress(leader_state: u8, current_slot: u64, next_leader_slot: u64) -> ProgressMessage {
        ProgressMessage {
            leader_state,
            current_slot_progress: 0,
            epoch: 0,
            current_slot,
            next_leader_slot,
            leader_range_end: next_leader_slot.saturating_add(3),
            remaining_cost_units: 48_000_000,
            remaining_allocated_accounts_data_size: 0,
            latest_blockhash: [0; 32],
            target_bank_time_ms: 400,
        }
    }

    /// Past the fill time: the whole block is the budget.
    fn ready(scheduler: &mut Scheduler, slot: u64) {
        let start = Instant::now() - Duration::from_secs(1);
        scheduler.on_progress(progress(LEADER_READY, slot, slot + 4), start);
    }

    /// The bank `ready` leads in `slot`.
    fn bank(slot: u64) -> Bank {
        (slot, 0, [0; 32])
    }

    /// A full crank of one transaction.
    fn one_bundle(transaction: Vec<u8>) -> Crank {
        Crank {
            bundles: vec![vec![transaction]],
            init_only: false,
        }
    }

    /// With nothing to crank: bundles run at once.
    fn lead(scheduler: &mut Scheduler, slot: u64) {
        ready(scheduler, slot);
        scheduler.on_crank(bank(slot), Some(Crank::default()));
    }

    fn writing(account: Pubkey) -> Vec<u8> {
        transaction(&Keypair::new(), &[account], 0)
    }

    fn bundle(data: &[u8]) -> Received {
        Received::Bundle(admit_bundle(vec![packet(data.to_vec())]).unwrap())
    }

    fn single(data: &[u8]) -> Received {
        Received::Packet(verify(packet(data.to_vec()), false).unwrap())
    }

    fn tpu(scheduler: &mut Scheduler, data: &[u8]) {
        let transaction = scheduler.copy_in(data).unwrap();
        scheduler.on_tpu(TpuToPackMessage {
            transaction,
            flags: 0,
            src_addr: [0; 16],
        });
    }

    /// A signed v0 transaction write-locking the first address of lookup table
    /// `table`, with no instructions.
    fn looking_up(table: Pubkey) -> Vec<u8> {
        let payer = Keypair::new();
        let mut message = vec![0x80, 1, 0, 0, 1];
        message.extend_from_slice(payer.pubkey().as_ref());
        message.extend_from_slice(&[0; 32]);
        message.extend([0, 1]);
        message.extend_from_slice(table.as_ref());
        message.extend([1, 0, 0]);
        let mut transaction = vec![1];
        transaction.extend_from_slice(payer.sign_message(&message).as_ref());
        transaction.extend(message);
        transaction
    }

    /// The check worker, passing all it is asked.
    fn check(scheduler: &mut Scheduler, agave: &mut AgaveSession) {
        check_with(scheduler, agave, &[], &[]);
    }

    /// The check worker's answer when all it is asked passes.
    fn passing(bundle: bool) -> CheckResponse {
        CheckResponse {
            parsing_and_sanitization_flags: 0,
            status_cache_check_flags: 0,
            fee_payer_balance_flags: 0,
            resolve_flags: resolve_flags::REQUESTED | resolve_flags::PERFORMED,
            scheduling_details_flags: scheduling_details_flags::REQUESTED
                | scheduling_details_flags::PERFORMED,
            age_nonce_check_flags: if bundle {
                0
            } else {
                age_nonce_check_flags::REQUESTED | age_nonce_check_flags::PERFORMED
            },
            included_slot: 0,
            transaction_fee: 5_000,
            prioritization_fee: 0,
            estimated_cost_units: 1_000,
            allocated_accounts_data_size: 0,
            balance_slot: 0,
            fee_payer_balance: 0,
            resolution_slot: 0,
            min_alt_deactivation_slot: u64::MAX,
            resolved_pubkeys: SharablePubkeys {
                offset: 0,
                num_pubkeys: 0,
            },
        }
    }

    /// Checks `data` alone, passing it with `prioritization_fee` and, if
    /// `validated`, its durable nonce validated.
    fn check_one(
        scheduler: &mut Scheduler,
        agave: &mut AgaveSession,
        data: &[u8],
        prioritization_fee: u64,
        validated: bool,
    ) {
        scheduler.on_block_engine(single(data));
        scheduler.send_checks();
        let worker = &mut agave.check_workers[0];
        let message = worker.pack_to_check_worker.try_read().unwrap();
        let mut response = passing(false);
        response.prioritization_fee = prioritization_fee;
        if validated {
            response.age_nonce_check_flags |= age_nonce_check_flags::VALIDATED_NONCE;
        }
        let responses =
            resolve_responses_from_iter(&worker.allocator, std::iter::once(response)).unwrap();
        let answer = CheckWorkerToPackMessage {
            batch: message.batch,
            processed_code: processed_codes::PROCESSED,
            responses,
        };
        worker.check_worker_to_pack.try_write(answer).unwrap();
        scheduler.poll_checks();
    }

    /// `check`, resolving any transaction's lookup tables to `loaded` and
    /// finding `processed` in the status cache when it is checked.
    fn check_with(
        scheduler: &mut Scheduler,
        agave: &mut AgaveSession,
        loaded: &[Pubkey],
        processed: &[Vec<u8>],
    ) {
        scheduler.send_checks();
        let worker = &mut agave.check_workers[0];
        while let Some(message) = worker.pack_to_check_worker.try_read() {
            let bundle = message.flags == BUNDLE_CHECK_FLAGS;
            assert!(bundle || [CHECK_FLAGS, RECHECK_FLAGS].contains(&message.flags));
            let response = passing(bundle);
            // SAFETY: the scheduler's batch, in flight.
            let batch: TransactionPtrBatch = unsafe {
                TransactionPtrBatch::from_sharable_transaction_batch_region(
                    &message.batch,
                    &worker.allocator,
                )
            };
            let responses: Vec<CheckResponse> = batch
                .iter()
                .map(|(transaction, ())| {
                    let status_cache = message.flags & check_message_flags::STATUS_CACHE_CHECKS;
                    if status_cache != 0 && processed.contains(&transaction.as_ref().to_vec()) {
                        let status_cache_check_flags = status_cache_check_flags::REQUESTED
                            | status_cache_check_flags::PERFORMED
                            | status_cache_check_flags::ALREADY_PROCESSED;
                        return CheckResponse {
                            status_cache_check_flags,
                            ..response
                        };
                    }
                    let view = SanitizedTransactionView::try_new_sanitized(transaction.as_ref());
                    if view.unwrap().total_writable_lookup_accounts() == 0 {
                        return response;
                    }
                    let size = u32::try_from(std::mem::size_of_val(loaded)).unwrap();
                    let pointer = worker.allocator.allocate(size).unwrap();
                    // SAFETY: a fresh allocation sized for `loaded`.
                    unsafe {
                        std::ptr::copy_nonoverlapping(
                            loaded.as_ptr(),
                            pointer.cast::<Pubkey>().as_ptr(),
                            loaded.len(),
                        );
                    }
                    let resolved_pubkeys = SharablePubkeys {
                        // SAFETY: allocated by this allocator.
                        offset: unsafe { worker.allocator.offset(pointer) },
                        num_pubkeys: u32::try_from(loaded.len()).unwrap(),
                    };
                    CheckResponse {
                        resolved_pubkeys,
                        ..response
                    }
                })
                .collect();
            let responses =
                resolve_responses_from_iter(&worker.allocator, responses.into_iter()).unwrap();
            let answer = CheckWorkerToPackMessage {
                batch: message.batch,
                processed_code: processed_codes::PROCESSED,
                responses,
            };
            worker.check_worker_to_pack.try_write(answer).unwrap();
        }
        scheduler.poll_checks();
    }

    fn dispatch(
        scheduler: &mut Scheduler,
        agave: &mut AgaveSession,
        worker: usize,
        now: Instant,
    ) -> Vec<PackToExecutionWorkerMessage> {
        scheduler.maybe_dispatch(now);
        std::iter::from_fn(|| agave.workers[worker].pack_to_worker.try_read()).collect()
    }

    fn transactions(
        agave: &AgaveSession,
        worker: usize,
        message: &PackToExecutionWorkerMessage,
    ) -> Vec<Vec<u8>> {
        // SAFETY: the scheduler's batch, in flight.
        let batch: TransactionPtrBatch = unsafe {
            TransactionPtrBatch::from_sharable_transaction_batch_region(
                &message.batch,
                &agave.workers[worker].allocator,
            )
        };
        batch
            .iter()
            .map(|(transaction, ())| transaction.as_ref().to_vec())
            .collect()
    }

    /// What the transaction workers were sent, sorted.
    fn scheduled(agave: &mut AgaveSession) -> Vec<Vec<u8>> {
        let mut sent = Vec::new();
        for worker in 0..BUNDLE_WORKER {
            while let Some(message) = agave.workers[worker].pack_to_worker.try_read() {
                sent.extend(transactions(agave, worker, &message));
            }
        }
        sent.sort();
        sent
    }

    fn answer(
        scheduler: &mut Scheduler,
        agave: &mut AgaveSession,
        worker: usize,
        message: PackToExecutionWorkerMessage,
        reasons: &[u8],
        now: Instant,
    ) {
        assert_eq!(reasons.len(), usize::from(message.batch.num_transactions));
        let agave_worker = &mut agave.workers[worker];
        let responses = reasons.iter().map(|&reason| ExecutionResponse {
            execution_slot: message.max_working_slot,
            not_included_reason: reason,
            execution_status: if reason == reasons::NONE {
                execution_statuses::SUCCESS
            } else {
                execution_statuses::NOT_INCLUDED
            },
            cost_units: if reason == reasons::NONE { 1_000 } else { 0 },
            fee_payer_balance: 0,
        });
        let responses = execution_responses_from_iter(&agave_worker.allocator, responses).unwrap();
        let answer = ExecutionWorkerToPackMessage {
            batch: message.batch,
            processed_code: processed_codes::PROCESSED,
            responses,
        };
        agave_worker.worker_to_pack.try_write(answer).unwrap();
        scheduler.poll_workers(now);
    }

    #[test]
    fn transactions_are_paced_over_the_fill_time_and_bundles_are_not() {
        let (mut scheduler, mut agave) = session();
        let start = Instant::now();
        let mut ready = progress(LEADER_READY, SLOT, SLOT);
        // 1_000 CUs a millisecond over 250 ms; each transaction costs 1_000.
        ready.remaining_cost_units = 250_000;
        scheduler.on_progress(ready, start);
        scheduler.on_crank(bank(SLOT), Some(Crank::default()));
        scheduler.on_block_engine(bundle(&writing(Pubkey::new_unique())));
        for _ in 0..2 {
            scheduler.on_block_engine(single(&writing(Pubkey::new_unique())));
        }
        check(&mut scheduler, &mut agave);
        let bundles = dispatch(&mut scheduler, &mut agave, BUNDLE_WORKER, start);
        assert_eq!([bundles.len(), scheduled(&mut agave).len()], [1, 0]);
        let at = start + Duration::from_millis(1);
        scheduler.maybe_dispatch(at);
        let (worker, message) = (0..BUNDLE_WORKER)
            .find_map(|worker| Some((worker, agave.workers[worker].pack_to_worker.try_read()?)))
            .unwrap();
        // Landed before the next progress message: used all the same.
        answer(
            &mut scheduler,
            &mut agave,
            worker,
            message,
            &[reasons::NONE],
            at,
        );
        scheduler.maybe_dispatch(at);
        assert!(scheduled(&mut agave).is_empty());
        // Still used after a progress message read before it landed.
        scheduler.on_progress(ready, at);
        scheduler.dirty = true;
        scheduler.maybe_dispatch(at);
        assert!(scheduled(&mut agave).is_empty());
        scheduler.maybe_dispatch(start + Duration::from_millis(2));
        assert_eq!(scheduled(&mut agave).len(), 1);
    }

    #[test]
    fn a_bundle_runs_locks_and_retries_whole() {
        let (mut scheduler, mut agave) = session();
        lead(&mut scheduler, SLOT);
        let last = Pubkey::new_unique();
        let members = [Pubkey::new_unique(), Pubkey::new_unique(), last].map(writing);
        let packets = members.iter().map(|data| packet(data.clone())).collect();
        scheduler.on_block_engine(Received::Bundle(admit_bundle(packets).unwrap()));
        check(&mut scheduler, &mut agave);
        let now = Instant::now();
        let sent = dispatch(&mut scheduler, &mut agave, BUNDLE_WORKER, now);
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].flags, BUNDLE_FLAGS);
        assert_eq!(transactions(&agave, BUNDLE_WORKER, &sent[0]), members);

        // The external worker's answer when one member's bank lock fails.
        let failure = reasons::ALL_OR_NOTHING_BATCH_FAILURE;
        let in_use = [failure, reasons::ACCOUNT_IN_USE, failure];
        answer(
            &mut scheduler,
            &mut agave,
            BUNDLE_WORKER,
            sent[0],
            &in_use,
            now,
        );
        scheduler.on_block_engine(single(&writing(last)));
        check(&mut scheduler, &mut agave);
        let sent = dispatch(
            &mut scheduler,
            &mut agave,
            BUNDLE_WORKER,
            now + RETRY_BACKOFF,
        );
        assert_eq!(sent.len(), 1);
        assert_eq!(transactions(&agave, BUNDLE_WORKER, &sent[0]), members);
        assert!(scheduled(&mut agave).is_empty());
    }

    #[test]
    fn transactions_stay_off_the_accounts_of_the_window_only() {
        let (mut scheduler, mut agave) = session();
        lead(&mut scheduler, SLOT);
        let accounts: Vec<Pubkey> = (0..BUNDLE_WINDOW + 2)
            .map(|_| Pubkey::new_unique())
            .collect();
        for account in &accounts {
            let member = transaction(&Keypair::new(), &[*account, system_program::id()], 0);
            scheduler.on_block_engine(bundle(&member));
        }
        check(&mut scheduler, &mut agave);
        let now = Instant::now();
        let landed = dispatch(&mut scheduler, &mut agave, BUNDLE_WORKER, now);
        answer(
            &mut scheduler,
            &mut agave,
            BUNDLE_WORKER,
            landed[0],
            &[reasons::NONE],
            now,
        );
        // `free` shares the bundles' read of the system program, a reserved key.
        let (first, outside, free) = (
            writing(accounts[1]),
            writing(accounts[BUNDLE_WINDOW + 1]),
            writing(system_program::id()),
        );
        for data in [&first, &outside, &free] {
            scheduler.on_block_engine(single(data));
        }
        check(&mut scheduler, &mut agave);
        let bundles = dispatch(&mut scheduler, &mut agave, BUNDLE_WORKER, now);
        assert_eq!(bundles.len(), 1);
        let mut expected = vec![outside, free];
        expected.sort();
        assert_eq!(scheduled(&mut agave), expected);

        answer(
            &mut scheduler,
            &mut agave,
            BUNDLE_WORKER,
            bundles[0],
            &[reasons::NONE],
            now,
        );
        scheduler.maybe_dispatch(now);
        assert_eq!(scheduled(&mut agave), [first]);
    }

    #[test]
    fn the_tip_crank_runs_first_and_holds_its_accounts_only() {
        let (mut scheduler, mut agave) = session();
        ready(&mut scheduler, SLOT);
        let (tip, free) = (Pubkey::new_unique(), Pubkey::new_unique());
        let first = writing(Pubkey::new_unique());
        scheduler.on_block_engine(bundle(&first));
        let [conflicting, other] = [tip, free].map(writing);
        for data in [&conflicting, &other] {
            scheduler.on_block_engine(single(data));
        }
        check(&mut scheduler, &mut agave);
        let crank = writing(tip);
        scheduler.on_crank(bank(SLOT), Some(one_bundle(crank.clone())));
        let now = Instant::now();
        let sent = dispatch(&mut scheduler, &mut agave, BUNDLE_WORKER, now);
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].flags, BUNDLE_FLAGS);
        assert_eq!(sent[0].max_working_slot, SLOT);
        assert_eq!(transactions(&agave, BUNDLE_WORKER, &sent[0]), [crank]);
        assert_eq!(scheduled(&mut agave), [other]);

        answer(
            &mut scheduler,
            &mut agave,
            BUNDLE_WORKER,
            sent[0],
            &[reasons::NONE],
            now,
        );
        let sent = dispatch(&mut scheduler, &mut agave, BUNDLE_WORKER, now);
        assert_eq!(transactions(&agave, BUNDLE_WORKER, &sent[0]), [first]);
        assert_eq!(scheduled(&mut agave), [conflicting]);
    }

    #[test]
    fn the_tip_crank_runs_with_no_bundle_queued() {
        let (mut scheduler, mut agave) = session();
        ready(&mut scheduler, SLOT);
        let crank = writing(Pubkey::new_unique());
        scheduler.on_crank(bank(SLOT), Some(one_bundle(crank.clone())));
        let sent = dispatch(&mut scheduler, &mut agave, BUNDLE_WORKER, Instant::now());
        assert_eq!(transactions(&agave, BUNDLE_WORKER, &sent[0]), [crank]);
    }

    #[test]
    fn only_a_landed_init_bundle_asks_for_the_crank_again() {
        for init_only in [false, true] {
            let (mut scheduler, mut agave) = session();
            let now = Instant::now();
            ready(&mut scheduler, SLOT);
            scheduler.on_block_engine(bundle(&writing(Pubkey::new_unique())));
            check(&mut scheduler, &mut agave);
            let crank = Crank {
                init_only,
                ..one_bundle(writing(Pubkey::new_unique()))
            };
            scheduler.on_crank(bank(SLOT), Some(crank));
            let crank = dispatch(&mut scheduler, &mut agave, BUNDLE_WORKER, now);
            let landed = [reasons::NONE];
            answer(
                &mut scheduler,
                &mut agave,
                BUNDLE_WORKER,
                crank[0],
                &landed,
                now,
            );
            let asked = scheduler.crank_wanted() == Some(bank(SLOT));
            let bundles = dispatch(&mut scheduler, &mut agave, BUNDLE_WORKER, now).len();
            assert_eq!((asked, bundles), (init_only, usize::from(!init_only)));
            if init_only {
                scheduler.on_crank(bank(SLOT), Some(Crank::default()));
                let bundles = dispatch(&mut scheduler, &mut agave, BUNDLE_WORKER, now);
                assert_eq!(bundles.len(), 1);
            }
        }
    }

    #[test]
    fn bundles_wait_for_the_tip_crank_and_skip_a_slot_where_it_fails() {
        let (mut scheduler, mut agave) = session();
        let now = Instant::now();
        let bundles = |scheduler: &mut Scheduler, agave: &mut AgaveSession| {
            scheduler.dirty = true;
            dispatch(scheduler, agave, BUNDLE_WORKER, now + RETRY_BACKOFF).len()
        };
        ready(&mut scheduler, SLOT);
        scheduler.on_block_engine(bundle(&writing(Pubkey::new_unique())));
        check(&mut scheduler, &mut agave);
        assert_eq!(
            bundles(&mut scheduler, &mut agave),
            0,
            "the crank not answered yet"
        );
        assert_eq!(scheduler.crank_wanted(), Some(bank(SLOT)));
        scheduler.on_crank(bank(SLOT), None);
        assert_eq!(scheduler.crank_wanted(), None, "asked once a slot");
        assert_eq!(bundles(&mut scheduler, &mut agave), 0);

        ready(&mut scheduler, SLOT + 1);
        scheduler.on_crank(
            bank(SLOT + 1),
            Some(one_bundle(writing(Pubkey::new_unique()))),
        );
        let crank = dispatch(&mut scheduler, &mut agave, BUNDLE_WORKER, now);
        let failed = [reasons::INSTRUCTION_ERROR];
        answer(
            &mut scheduler,
            &mut agave,
            BUNDLE_WORKER,
            crank[0],
            &failed,
            now,
        );
        assert_eq!(bundles(&mut scheduler, &mut agave), 0);

        lead(&mut scheduler, SLOT + 2);
        assert_eq!(
            bundles(&mut scheduler, &mut agave),
            1,
            "kept for the next slot"
        );
    }

    #[test]
    fn a_new_bank_in_the_slot_returns_held_transactions_and_restarts_pacing() {
        let (mut scheduler, mut agave) = session();
        lead(&mut scheduler, SLOT);
        scheduler.on_block_engine(single(&writing(Pubkey::new_unique())));
        check(&mut scheduler, &mut agave);
        let now = Instant::now();
        scheduler.maybe_dispatch(now);
        let (worker, message) = (0..BUNDLE_WORKER)
            .find_map(|worker| Some((worker, agave.workers[worker].pack_to_worker.try_read()?)))
            .unwrap();
        let over = [reasons::WOULD_EXCEED_MAX_BLOCK_COST_LIMIT];
        answer(&mut scheduler, &mut agave, worker, message, &over, now);
        let start = now - Duration::from_secs(1);
        let mut same_slot = progress(LEADER_READY, SLOT, SLOT + 4);
        scheduler.on_progress(same_slot, start);
        scheduler.dirty = true;
        scheduler.maybe_dispatch(now);
        assert!(scheduled(&mut agave).is_empty(), "the same bank");
        same_slot.latest_blockhash = [1; 32];
        scheduler.on_progress(same_slot, start);
        assert!(scheduler.pacer.is_some_and(|pacer| pacer.start == start));
        scheduler.maybe_dispatch(now);
        assert_eq!(scheduled(&mut agave).len(), 1);
    }

    /// Replaces the bank in `SLOT` directly or, as the validator does, through
    /// a moment without a bank; returns the new bank.
    fn replace_bank(scheduler: &mut Scheduler, without_bank_first: bool) -> Bank {
        let start = Instant::now() - Duration::from_secs(1);
        if without_bank_first {
            scheduler.on_progress(progress(LEADER_STARTING, SLOT, SLOT), start);
        }
        let mut replaced = progress(LEADER_READY, SLOT, SLOT + 4);
        replaced.latest_blockhash = [1; 32];
        scheduler.on_progress(replaced, start);
        let new = (SLOT, 0, [1; 32]);
        assert_eq!(scheduler.crank_wanted(), Some(new));
        new
    }

    #[test]
    fn a_replaced_bank_holds_bundles_until_its_own_crank() {
        for without_bank_first in [false, true] {
            let (mut scheduler, mut agave) = session();
            lead(&mut scheduler, SLOT);
            let new = replace_bank(&mut scheduler, without_bank_first);
            scheduler.on_block_engine(bundle(&writing(Pubkey::new_unique())));
            check(&mut scheduler, &mut agave);
            // An answer built for the old bank, arriving late.
            scheduler.on_crank(bank(SLOT), Some(Crank::default()));
            let now = Instant::now();
            assert!(dispatch(&mut scheduler, &mut agave, BUNDLE_WORKER, now).is_empty());
            scheduler.on_crank(new, Some(Crank::default()));
            assert_eq!(
                dispatch(&mut scheduler, &mut agave, BUNDLE_WORKER, now).len(),
                1
            );
        }
    }

    /// A sad handover: the crank asked for the old bank was read from its
    /// replacement, runs there with the old blockhash and fails.
    #[test]
    fn the_old_bank_crank_outcome_leaves_the_new_bank_crank_and_lane_alone() {
        for without_bank_first in [false, true] {
            for reason in [reasons::BLOCKHASH_NOT_FOUND, reasons::ACCOUNT_IN_USE] {
                let (mut scheduler, mut agave) = session();
                let now = Instant::now();
                ready(&mut scheduler, SLOT);
                let first = writing(Pubkey::new_unique());
                scheduler.on_block_engine(bundle(&first));
                check(&mut scheduler, &mut agave);
                scheduler.on_crank(bank(SLOT), Some(one_bundle(writing(Pubkey::new_unique()))));
                let old = dispatch(&mut scheduler, &mut agave, BUNDLE_WORKER, now);
                let new = replace_bank(&mut scheduler, without_bank_first);
                let crank = writing(Pubkey::new_unique());
                scheduler.on_crank(new, Some(one_bundle(crank.clone())));
                answer(
                    &mut scheduler,
                    &mut agave,
                    BUNDLE_WORKER,
                    old[0],
                    &[reason],
                    now,
                );
                let at = now + RETRY_BACKOFF;
                let sent = dispatch(&mut scheduler, &mut agave, BUNDLE_WORKER, at);
                assert_eq!(
                    transactions(&agave, BUNDLE_WORKER, &sent[0]),
                    [crank],
                    "reason {reason}"
                );
                let landed = [reasons::NONE];
                answer(
                    &mut scheduler,
                    &mut agave,
                    BUNDLE_WORKER,
                    sent[0],
                    &landed,
                    at,
                );
                let sent = dispatch(&mut scheduler, &mut agave, BUNDLE_WORKER, at);
                assert_eq!(transactions(&agave, BUNDLE_WORKER, &sent[0]), [first]);
            }
        }
    }

    /// Answers one bundle with `reason` in `slot` each time it runs; returns
    /// whether it ran again at once, after the backoff, and in the next slot.
    fn retried(reason: u8, slot: u64) -> [bool; 3] {
        let (mut scheduler, mut agave) = session();
        lead(&mut scheduler, SLOT);
        scheduler.on_block_engine(bundle(&writing(Pubkey::new_unique())));
        check(&mut scheduler, &mut agave);
        let now = Instant::now();
        let mut run = |scheduler: &mut Scheduler, at: Instant| {
            let sent = dispatch(scheduler, &mut agave, BUNDLE_WORKER, at);
            for mut message in sent.iter().copied() {
                message.max_working_slot = slot;
                answer(scheduler, &mut agave, BUNDLE_WORKER, message, &[reason], at);
            }
            !sent.is_empty()
        };
        assert!(run(&mut scheduler, now));
        let at_once = run(&mut scheduler, now);
        let after_backoff = run(&mut scheduler, now + RETRY_BACKOFF);
        lead(&mut scheduler, SLOT + 1);
        let next_slot = run(&mut scheduler, now + RETRY_BACKOFF * 2);
        [at_once, after_backoff, next_slot]
    }

    #[test]
    fn bundles_are_retried_or_dropped_as_bundle_stage_did() {
        assert_eq!(retried(reasons::ACCOUNT_IN_USE, SLOT), [false, true, true]);
        // No active bank: no slot, nothing parked.
        assert_eq!(retried(reasons::BANK_NOT_AVAILABLE, 0), [false, true, true]);
        assert_eq!(
            retried(reasons::BANK_NOT_AVAILABLE, SLOT),
            [false, false, true]
        );
        assert_eq!(
            retried(reasons::WOULD_EXCEED_MAX_BLOCK_COST_LIMIT, SLOT),
            [false, false, true]
        );
        for reason in [
            reasons::INSTRUCTION_ERROR,
            reasons::PROGRAM_CACHE_HIT_MAX_LIMIT,
            reasons::ALL_OR_NOTHING_BATCH_FAILURE,
            reasons::BLOCKHASH_NOT_FOUND,
        ] {
            assert_eq!(retried(reason, SLOT), [false; 3], "reason {reason}");
        }
    }

    #[test]
    fn a_bank_lock_holds_the_lane_for_40_ms_then_the_bundle_waits_for_the_next_slot() {
        let (mut scheduler, mut agave) = session();
        lead(&mut scheduler, SLOT);
        let [a, b] = [Pubkey::new_unique(), Pubkey::new_unique()].map(writing);
        for data in [&a, &b] {
            scheduler.on_block_engine(bundle(data));
        }
        check(&mut scheduler, &mut agave);
        let now = Instant::now();
        // Two passes before the answers: nothing joins a bundle in flight.
        let mut run = |scheduler: &mut Scheduler, at: Instant, reason: u8| {
            let mut sent = Vec::new();
            for _ in 0..2 {
                scheduler.dirty = true;
                sent.extend(dispatch(scheduler, &mut agave, BUNDLE_WORKER, at));
            }
            let ran: Vec<_> = sent
                .iter()
                .map(|message| transactions(&agave, BUNDLE_WORKER, message))
                .collect();
            for message in sent {
                answer(scheduler, &mut agave, BUNDLE_WORKER, message, &[reason], at);
            }
            ran
        };
        let in_use = reasons::ACCOUNT_IN_USE;
        assert_eq!(run(&mut scheduler, now, in_use), [[&a[..]]]);
        assert!(
            run(&mut scheduler, now, in_use).is_empty(),
            "the lane waits"
        );
        let lapsed = now + MAX_BUNDLE_LOCK_WAIT;
        assert_eq!(run(&mut scheduler, lapsed, in_use), [[&a[..]]]);
        assert_eq!(scheduler.stats.bundles_retried.0, 1);
        assert_eq!(run(&mut scheduler, lapsed, reasons::NONE), [[&b[..]]]);
        lead(&mut scheduler, SLOT + 1);
        assert_eq!(run(&mut scheduler, lapsed, reasons::NONE), [[&a[..]]]);
    }

    #[test]
    fn what_touches_a_filter_key_is_dropped_but_the_crank() {
        let (mut scheduler, mut agave) = session();
        let (filtered, tip_payment) = (Pubkey::new_unique(), Pubkey::new_unique());
        let payer = Keypair::new();
        scheduler.filter_keys = HashSet::from([filtered, tip_payment, payer.pubkey()]);
        ready(&mut scheduler, SLOT);
        scheduler.on_block_engine(bundle(&transaction(&payer, &[], 0)));
        tpu(&mut scheduler, &writing(filtered));
        let trusted = verify(packet(writing(filtered)), true).unwrap();
        scheduler.on_block_engine(Received::Packet(trusted));
        scheduler.on_block_engine(single(&looking_up(Pubkey::new_unique())));
        let kept = writing(Pubkey::new_unique());
        scheduler.on_block_engine(single(&kept));
        for member in [writing(filtered), looking_up(Pubkey::new_unique())] {
            let packets = vec![packet(writing(Pubkey::new_unique())), packet(member)];
            scheduler.on_block_engine(Received::Bundle(admit_bundle(packets).unwrap()));
        }
        check_with(&mut scheduler, &mut agave, &[filtered], &[]);
        assert_eq!(scheduler.items.len(), 1);
        assert_eq!(scheduler.stats.num_bundles_dropped_packet_filter_error.0, 3);
        assert_eq!(scheduler.bundle_transactions, 0);
        let crank = writing(tip_payment);
        scheduler.on_crank(bank(SLOT), Some(one_bundle(crank.clone())));
        let sent = dispatch(&mut scheduler, &mut agave, BUNDLE_WORKER, Instant::now());
        assert_eq!(transactions(&agave, BUNDLE_WORKER, &sent[0]), [crank]);
        assert_eq!(scheduled(&mut agave), [kept]);
    }

    #[test]
    fn reserved_keys_and_invoked_programs_are_locked_read_only() {
        let (mut scheduler, mut agave) = session();
        lead(&mut scheduler, SLOT);
        let payer = Keypair::new();
        let (program, clock) = (Pubkey::new_unique(), solana_sdk_ids::sysvar::clock::id());
        let mut message = transaction(&payer, &[program, clock], 0).split_off(65);
        // One instruction invoking `program`, with no accounts and no data.
        message.pop();
        message.extend([1, 1, 0, 0]);
        let mut invoking = vec![1];
        invoking.extend_from_slice(payer.sign_message(&message).as_ref());
        invoking.extend(message);
        scheduler.on_block_engine(single(&invoking));
        check(&mut scheduler, &mut agave);
        let locks = &scheduler.items.values().next().unwrap().locks;
        let expected = [(payer.pubkey(), true), (program, false), (clock, false)];
        assert_eq!(*locks, expected);
    }

    #[test]
    fn a_writable_lookup_table_address_is_locked_writable() {
        let (mut scheduler, mut agave) = session();
        let loaded = Pubkey::new_unique();
        scheduler.on_block_engine(single(&looking_up(Pubkey::new_unique())));
        check_with(&mut scheduler, &mut agave, &[loaded], &[]);
        let item = scheduler.items.values().next().expect("kept");
        assert_eq!(item.locks[1..], [(loaded, true)]);
    }

    /// A signed legacy transaction whose one instruction advances `nonce`.
    fn advancing(nonce: Pubkey) -> Vec<u8> {
        let payer = Keypair::new();
        let mut message = transaction(&payer, &[nonce, system_program::id()], 0).split_off(65);
        // `AdvanceNonceAccount` on the nonce account.
        message.pop();
        message.extend([1, 2, 1, 1, 4, 4, 0, 0, 0]);
        let mut advancing = vec![1];
        advancing.extend_from_slice(payer.sign_message(&message).as_ref());
        advancing.extend(message);
        advancing
    }

    #[test]
    fn a_durable_nonce_is_held_by_its_highest_validated_queued_transaction() {
        let (mut scheduler, mut agave) = session();
        lead(&mut scheduler, SLOT);
        let now = Instant::now();
        let nonce = Pubkey::new_unique();
        let first = advancing(nonce);
        check_one(&mut scheduler, &mut agave, &first, 10, true);
        for lower_or_equal in [5, 10] {
            check_one(
                &mut scheduler,
                &mut agave,
                &advancing(nonce),
                lower_or_equal,
                false,
            );
        }
        let recent = advancing(nonce);
        let validated = advancing(nonce);
        check_one(&mut scheduler, &mut agave, &recent, 20, false);
        assert_eq!(scheduler.items.len(), 2, "both queued");
        check_one(&mut scheduler, &mut agave, &validated, 30, true);
        scheduler.maybe_dispatch(now);
        let (worker, message) = (0..BUNDLE_WORKER)
            .find_map(|worker| Some((worker, agave.workers[worker].pack_to_worker.try_read()?)))
            .unwrap();
        let mut sent = transactions(&agave, worker, &message);
        sent.sort();
        let mut expected = vec![recent, validated];
        expected.sort();
        assert_eq!(sent, expected, "the first evicted");

        check_one(&mut scheduler, &mut agave, &advancing(nonce), 40, true);
        assert!(scheduler.items.is_empty(), "its holder in flight");
        let landed = [reasons::NONE; 2];
        answer(&mut scheduler, &mut agave, worker, message, &landed, now);
        check_one(&mut scheduler, &mut agave, &advancing(nonce), 5, true);
        assert_eq!(scheduler.items.len(), 1, "its holder released");

        // Agave rechecks in place: a holder out for recheck is still queued.
        scheduler.on_progress(progress(NOT_LEADER, SLOT + 1, SLOT + 4), now);
        check_one(&mut scheduler, &mut agave, &advancing(nonce), 10, true);
        let held = [scheduler.rechecking.len(), scheduler.items.len()];
        assert_eq!(held, [1, 1], "the old holder rechecked, the new queued");
        check(&mut scheduler, &mut agave);
        assert_eq!(scheduler.items.len(), 1, "the old holder released");
    }

    #[test]
    fn bundle_members_are_checked_for_age_nonce_and_payer_only_at_execution() {
        let (mut scheduler, agave) = session();
        lead(&mut scheduler, SLOT);
        scheduler.on_block_engine(bundle(&writing(Pubkey::new_unique())));
        scheduler.send_checks();
        let sent = agave.check_workers[0]
            .pack_to_check_worker
            .try_read()
            .unwrap();
        let at_execution =
            check_message_flags::AGE_NONCE_CHECKS | check_message_flags::LOAD_FEE_PAYER_BALANCE;
        assert_eq!(sent.flags & at_execution, 0);
    }

    #[test]
    fn a_bundle_waits_for_the_checks_of_earlier_ones() {
        let (mut scheduler, mut agave) = session();
        lead(&mut scheduler, SLOT);
        for _ in 0..2 {
            scheduler.on_block_engine(bundle(&writing(Pubkey::new_unique())));
        }
        scheduler.send_checks();
        let worker = &mut agave.check_workers[0];
        let newer = std::iter::from_fn(|| worker.pack_to_check_worker.try_read());
        let responses =
            resolve_responses_from_iter(&worker.allocator, std::iter::once(passing(true))).unwrap();
        let answer = CheckWorkerToPackMessage {
            batch: newer.last().unwrap().batch,
            processed_code: processed_codes::PROCESSED,
            responses,
        };
        worker.check_worker_to_pack.try_write(answer).unwrap();
        scheduler.poll_checks();
        assert_eq!(scheduler.bundles.len(), 1);
        assert!(dispatch(&mut scheduler, &mut agave, BUNDLE_WORKER, Instant::now()).is_empty());
    }

    #[test]
    fn a_bundle_parked_for_the_next_slot_holds_no_later_one_back() {
        let (mut scheduler, mut agave) = session();
        lead(&mut scheduler, SLOT);
        let account = Pubkey::new_unique();
        scheduler.on_block_engine(bundle(&writing(account)));
        check(&mut scheduler, &mut agave);
        let now = Instant::now();
        let sent = dispatch(&mut scheduler, &mut agave, BUNDLE_WORKER, now);
        let throttled = reasons::WOULD_EXCEED_MAX_ACCOUNT_COST_LIMIT;
        answer(
            &mut scheduler,
            &mut agave,
            BUNDLE_WORKER,
            sent[0],
            &[throttled],
            now,
        );
        let later = writing(account);
        scheduler.on_block_engine(bundle(&later));
        check(&mut scheduler, &mut agave);
        let sent = dispatch(&mut scheduler, &mut agave, BUNDLE_WORKER, now);
        assert_eq!(sent.len(), 1);
        assert_eq!(transactions(&agave, BUNDLE_WORKER, &sent[0]), [later]);
    }

    #[test]
    fn a_bundle_parked_for_the_next_slot_keeps_its_place_in_the_queue() {
        let (mut scheduler, mut agave) = session();
        lead(&mut scheduler, SLOT);
        let queued: Vec<Vec<u8>> = (0..4).map(|_| writing(Pubkey::new_unique())).collect();
        for data in &queued {
            scheduler.on_block_engine(bundle(data));
        }
        check(&mut scheduler, &mut agave);
        let now = Instant::now();
        let mut ran = Vec::new();
        let mut run = |scheduler: &mut Scheduler, reason: u8| {
            let sent = dispatch(scheduler, &mut agave, BUNDLE_WORKER, now);
            ran.extend(transactions(&agave, BUNDLE_WORKER, &sent[0]));
            answer(
                scheduler,
                &mut agave,
                BUNDLE_WORKER,
                sent[0],
                &[reason],
                now,
            );
        };
        run(&mut scheduler, reasons::WOULD_EXCEED_MAX_BLOCK_COST_LIMIT);
        run(&mut scheduler, reasons::NONE);
        lead(&mut scheduler, SLOT + 1);
        for _ in 0..3 {
            run(&mut scheduler, reasons::NONE);
        }
        assert_eq!(ran, [0, 1, 0, 2, 3].map(|at| queued[at].clone()));
    }

    #[test]
    fn bundles_are_dropped_when_the_leader_slot_is_far_or_past_and_kept_when_near() {
        let (mut scheduler, _agave) = session();
        let now = Instant::now();
        let near = progress(NOT_LEADER, 100, 100 + HOLD_SLOTS - 1);
        scheduler.on_progress(near, now);
        scheduler.on_block_engine(bundle(&writing(Pubkey::new_unique())));
        // Kept `HOLD_SLOTS - 1` ahead, and before and at the start of the window 24..=27.
        for kept in [
            near,
            progress(NOT_LEADER, 20, 24),
            progress(LEADER_STARTING, 24, 24),
        ] {
            scheduler.on_progress(kept, now);
            assert_eq!(scheduler.unchecked_bundles.len(), 1);
        }
        // Dropped past the window, or `HOLD_SLOTS` and more ahead.
        for (slot, next) in [(28, 24), (100, 100 + HOLD_SLOTS), (100, u64::MAX)] {
            scheduler.on_progress(progress(NOT_LEADER, slot, next), now);
            assert!(scheduler.unchecked_bundles.is_empty());
            assert_eq!(scheduler.bundle_transactions, 0);
            scheduler.on_block_engine(bundle(&writing(Pubkey::new_unique())));
            assert!(scheduler.unchecked_bundles.is_empty(), "dropped on arrival");
        }
        assert_eq!(scheduler.stats.num_bundles_cleared.0, 4);
    }

    #[test]
    fn queued_transactions_are_dropped_when_the_leader_slot_is_far() {
        let (mut scheduler, mut agave) = session();
        let now = Instant::now();
        scheduler.on_progress(progress(NOT_LEADER, 100, 100 + HOLD_SLOTS - 1), now);
        scheduler.on_block_engine(single(&writing(Pubkey::new_unique())));
        check(&mut scheduler, &mut agave);
        assert_eq!(scheduler.items.len(), 1, "kept while Hold");
        scheduler.on_progress(progress(NOT_LEADER, 100, 100 + HOLD_SLOTS), now);
        assert!(scheduler.items.is_empty() && scheduler.priority_queue.is_empty());
        scheduler.on_block_engine(single(&writing(Pubkey::new_unique())));
        assert!(scheduler.unchecked.is_empty(), "dropped on arrival");
    }

    #[test]
    fn a_full_queue_drops_its_lowest_newest_transaction() {
        let (mut scheduler, _agave) = session();
        let mut queue = |priority: u64| {
            let region = scheduler.copy_in(&[0]).unwrap();
            let mut item = scheduler.item(vec![region], None);
            (item.priority, item.admitted) = (priority, item.seq);
            let seq = item.seq;
            scheduler.queue(item);
            seq
        };
        let newest_equal = (0..MAX_TRANSACTIONS).map(|_| queue(2)).last().unwrap();
        let lowest = queue(1);
        let highest = queue(3);
        assert_eq!(scheduler.items.len(), MAX_TRANSACTIONS);
        assert!(!scheduler.items.contains_key(&lowest));
        assert!(!scheduler.items.contains_key(&newest_equal));
        assert!(scheduler.items.contains_key(&highest));
    }

    #[test]
    fn transactions_in_flight_count_against_the_queue_capacity() {
        let (mut scheduler, _agave) = session();
        scheduler.in_flight_transactions[0] = MAX_TRANSACTIONS;
        let item = scheduler.item(vec![scheduler.copy_in(&[0]).unwrap()], None);
        scheduler.queue(item);
        assert!(scheduler.items.is_empty());
    }

    #[test]
    fn transactions_past_the_unchecked_bound_are_dropped() {
        let (mut scheduler, _agave) = session();
        for _ in 1..MAX_UNCHECKED {
            let item = scheduler.item(Vec::new(), None);
            scheduler.unchecked.push(item);
        }
        for _ in 0..2 {
            tpu(&mut scheduler, &writing(Pubkey::new_unique()));
        }
        scheduler.on_block_engine(single(&writing(Pubkey::new_unique())));
        assert_eq!(scheduler.unchecked.len(), MAX_UNCHECKED);
        assert_eq!(scheduler.signatures.len(), 1, "the first only");
        scheduler.on_block_engine(bundle(&writing(Pubkey::new_unique())));
        assert_eq!(scheduler.unchecked_bundles.len(), 1);
    }

    #[test]
    fn a_bundle_past_the_bundle_capacity_is_refused_as_container_full() {
        let (mut scheduler, _agave) = session();
        scheduler.bundle_transactions = MAX_BUNDLE_TRANSACTIONS - 1;
        for _ in 0..2 {
            scheduler.on_block_engine(bundle(&writing(Pubkey::new_unique())));
        }
        assert_eq!(scheduler.unchecked_bundles.len(), 1);
        assert_eq!(scheduler.bundle_transactions, MAX_BUNDLE_TRANSACTIONS);
        assert_eq!(scheduler.stats.num_bundles_dropped_container_full.0, 1);
    }

    #[test]
    fn transactions_over_a_block_limit_wait_for_the_next_slot() {
        let (mut scheduler, mut agave) = session();
        lead(&mut scheduler, SLOT);
        for _ in 0..2 {
            scheduler.on_block_engine(single(&writing(Pubkey::new_unique())));
        }
        check(&mut scheduler, &mut agave);
        let now = Instant::now();
        let mut sent: Vec<_> = (0..BUNDLE_WORKER)
            .flat_map(|worker| {
                dispatch(&mut scheduler, &mut agave, worker, now)
                    .into_iter()
                    .map(move |message| (worker, message))
            })
            .collect();
        assert_eq!(sent.len(), 2);
        let (late_worker, late) = sent.pop().unwrap();
        let (worker, message) = sent.pop().unwrap();
        let over = [reasons::WOULD_EXCEED_MAX_BLOCK_COST_LIMIT];
        answer(&mut scheduler, &mut agave, worker, message, &over, now);
        scheduler.maybe_dispatch(now);
        assert!(scheduled(&mut agave).is_empty(), "held through its slot");
        lead(&mut scheduler, SLOT + 1);
        answer(&mut scheduler, &mut agave, late_worker, late, &over, now);
        scheduler.maybe_dispatch(now + Duration::from_secs(1));
        assert_eq!(scheduled(&mut agave).len(), 2, "both sent in the next slot");
    }

    #[test]
    fn a_new_bank_waits_for_the_old_banks_transaction_batches_but_not_bundles() {
        let (mut scheduler, mut agave) = session();
        lead(&mut scheduler, SLOT);
        scheduler.on_block_engine(single(&writing(Pubkey::new_unique())));
        check(&mut scheduler, &mut agave);
        let now = Instant::now();
        scheduler.maybe_dispatch(now);
        let (worker, old) = (0..BUNDLE_WORKER)
            .find_map(|worker| Some((worker, agave.workers[worker].pack_to_worker.try_read()?)))
            .unwrap();
        lead(&mut scheduler, SLOT + 1);
        let next = writing(Pubkey::new_unique());
        scheduler.on_block_engine(single(&next));
        scheduler.on_block_engine(bundle(&writing(Pubkey::new_unique())));
        check(&mut scheduler, &mut agave);
        let later = now + Duration::from_secs(1);
        assert_eq!(
            dispatch(&mut scheduler, &mut agave, BUNDLE_WORKER, later).len(),
            1
        );
        assert!(scheduled(&mut agave).is_empty());
        let landed = [reasons::NONE];
        answer(&mut scheduler, &mut agave, worker, old, &landed, now);
        scheduler.maybe_dispatch(later);
        assert_eq!(scheduled(&mut agave), [next]);
    }

    #[test]
    fn queued_transactions_are_rechecked_between_leader_slots_only() {
        let (mut scheduler, mut agave) = session();
        let [landed, kept] = [Pubkey::new_unique(), Pubkey::new_unique()].map(writing);
        for data in [&landed, &kept] {
            scheduler.on_block_engine(single(data));
        }
        check(&mut scheduler, &mut agave);
        check_with(&mut scheduler, &mut agave, &[], &[landed]);
        assert_eq!(scheduler.items.len(), 1);
        lead(&mut scheduler, SLOT);
        check_with(&mut scheduler, &mut agave, &[], std::slice::from_ref(&kept));
        scheduler.maybe_dispatch(Instant::now());
        assert_eq!(scheduled(&mut agave), [kept]);
    }

    #[test]
    fn the_recheck_sweeps_in_chunks_and_a_leader_slot_waits_for_it() {
        let (mut scheduler, mut agave) = session();
        let account = Pubkey::new_unique();
        let queued: Vec<Vec<u8>> = (0..RECHECK_CHUNK + 2).map(|_| writing(account)).collect();
        for data in &queued {
            scheduler.on_block_engine(single(data));
        }
        check(&mut scheduler, &mut agave);
        let recheck = |scheduler: &mut Scheduler, agave: &mut AgaveSession| {
            scheduler.send_checks();
            let mut sizes: Vec<usize> = scheduler
                .checking
                .values()
                .filter_map(|checking| match checking {
                    Checking::Recheck(items) => Some(items.len()),
                    _ => None,
                })
                .collect();
            sizes.sort();
            check(scheduler, agave);
            sizes
        };
        assert_eq!(recheck(&mut scheduler, &mut agave), [2, 42, 42, 42]);
        assert_eq!(recheck(&mut scheduler, &mut agave), [2]);
        scheduler.send_checks();
        assert_eq!(
            scheduler.rechecking.len(),
            RECHECK_CHUNK,
            "wrapped to the top"
        );
        lead(&mut scheduler, SLOT);
        let now = Instant::now();
        scheduler.maybe_dispatch(now);
        assert!(scheduled(&mut agave).is_empty());
        check_with(&mut scheduler, &mut agave, &[], &queued[..1]);
        let sent: Vec<Vec<u8>> = dispatch(&mut scheduler, &mut agave, 0, now)
            .iter()
            .flat_map(|message| transactions(&agave, 0, message))
            .collect();
        assert_eq!(sent, queued[1..]);
    }

    #[test]
    fn a_fee_payer_is_left_empty_or_rent_exempt() {
        assert_eq!(
            RENT_EXEMPT_PAYER,
            solana_rent::Rent::default().minimum_balance(0)
        );
        let fee = 5_000;
        assert!(pays_fee(fee, fee));
        assert!(!pays_fee(fee + RENT_EXEMPT_PAYER - 1, fee));
        assert!(pays_fee(fee + RENT_EXEMPT_PAYER, fee));
        assert!(pays_fee(1, 0) && !pays_fee(0, 0));
    }

    #[test]
    fn a_transaction_from_the_tpu_and_the_block_engine_is_queued_once() {
        let (mut scheduler, mut agave) = session();
        let data = writing(Pubkey::new_unique());
        tpu(&mut scheduler, &data);
        scheduler.on_block_engine(single(&data));
        // Two v1 transactions alike in the bytes a legacy signature takes.
        let payer = Keypair::new();
        for writable in [Pubkey::new_unique(), Pubkey::new_unique()] {
            scheduler.on_block_engine(single(&v1(&payer, writable)));
        }
        check(&mut scheduler, &mut agave);
        assert_eq!(scheduler.items.len(), 3);
        let far = progress(NOT_LEADER, 100, 100 + HOLD_SLOTS);
        scheduler.on_progress(far, Instant::now());
        assert!(scheduler.signatures.is_empty(), "gone with the transaction");
    }

    #[test]
    fn bundle_stage_counters_follow_each_bundle() {
        let (mut scheduler, mut agave) = session();
        lead(&mut scheduler, SLOT);
        let reason = Refusal::BundleTooLarge;
        scheduler.on_block_engine(Received::Refused { packets: 6, reason });
        let answers = [
            reasons::NONE,
            reasons::WOULD_EXCEED_MAX_BLOCK_COST_LIMIT,
            reasons::INSTRUCTION_ERROR,
            reasons::TOO_MANY_ACCOUNT_LOCKS,
        ];
        for _ in answers {
            scheduler.on_block_engine(bundle(&writing(Pubkey::new_unique())));
        }
        check(&mut scheduler, &mut agave);
        let now = Instant::now();
        for reason in answers {
            let sent = dispatch(&mut scheduler, &mut agave, BUNDLE_WORKER, now);
            answer(
                &mut scheduler,
                &mut agave,
                BUNDLE_WORKER,
                sent[0],
                &[reason],
                now,
            );
        }
        let stats = &scheduler.stats;
        assert_eq!(
            [stats.num_bundles_received, stats.num_packets_received],
            [Saturating(5), Saturating(10)]
        );
        let dropped = [
            stats.num_bundles_dropped,
            stats.num_bundles_dropped_bundle_too_large,
        ];
        assert_eq!(dropped, [Saturating(1); 2]);
        assert_eq!(stats.newly_buffered_bundles_count.0, 4);
        let settled = [
            stats.bundles_processed,
            stats.bundles_retried,
            stats.bundles_failed,
            stats.bundle_lock_errors,
        ];
        assert_eq!(settled, [Saturating(1); 4]);
        assert_eq!(scheduler.bundle_transactions, 1);
    }
}
