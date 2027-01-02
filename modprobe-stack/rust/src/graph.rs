// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Compact integer-indexed dependency DAG for parallel kernel module loading.
//!
//! Features:
//! - Single-pass DAG construction from `ModuleConfig` (`modules.dep`, `modules.softdep`,
//!   `modules.blocklist`, `modules.options`, `modules.load`, optional lazy `modules.alias`).
//! - Boot-Critical Priority Wave: marks critical-path boot modules and ALL of their
//!   transitive hard + soft dependencies as Priority 0 so they drain before general modules.
//! - Blocklist enforcement across both `modules.load`, hard dependencies (propagated upward),
//!   and `pre:`/`post:` softdeps (blocklisted softdeps are never loaded).
//! - Deterministic 3-color iterative DFS cycle detection & safe back-edge breaking so
//!   malformed or mutual softdep/hard-dep graphs can never deadlock worker threads.
//! - Exact Android `libmodprobe` semantics: failed hard deps skip dependents, while failed
//!   or built-in (missing) softdeps still unblock their parent module.

use std::cmp::{Ordering, Reverse};
use std::collections::{BinaryHeap, HashMap, HashSet, VecDeque};

use crate::parser::{ModuleConfig, ModuleOptions};

/// Boot-critical modules for POCO F7 (`onyx`, SM8735) scheduled in Priority Wave 0
/// along with all of their transitive dependencies.
///
/// Canonicalized (`-` normalized to `_`):
/// - TEE / Keymint / Secure Invoke: `smcinvoke_dlkm`, `qseecom_proxy`
/// - ADSP / FastRPC / IPC / QRTR: `qcom_q6v5_pas`, `frpc_adsprpc`, `qcom_glink_smem`, `qrtr_smd`
/// - Display, GPU & Touch bringup: `msm_drm`, `msm_kgsl`, `xiaomi_touch`, `nt36532_touch`
/// - WLAN platform IPC: `icnss2`, `cnss_plat_ipc_qmi_svc`
pub const CRITICAL_BOOT_MODULES: &[&str] = &[
    "smcinvoke_dlkm",
    "qseecom_proxy",
    "qcom_q6v5_pas",
    "msm_drm",
    "msm_kgsl",
    "aw882xx_dlkm",
    "frpc_adsprpc",
    "xiaomi_touch",
    "nt36532_touch",
    "icnss2",
    "cnss_plat_ipc_qmi_svc",
    "qcom_glink_smem",
    "qrtr_smd",
];

/// Heavy non-boot-critical modules scheduled in Wave 2 (after `Critical` and `Normal` waves)
/// so they do not delay `vendor.all.modules.ready` or contend with `init`/`vold`/`zygote`
/// during early boot (skipped in offline `charger` mode).
/// Also defers alternate SmartPA drivers (`sia91xx_*`) after `aw882xx_dlkm` (Wave 0) so
/// `aw882xx_dlkm` deterministically claims `smartpa_type = aw882xx` first.
pub const DEFERRED_BOOT_MODULES: &[&str] = &[
    "sc8581",
    "camera",
    "si_haptic",
    "mca_strategy_fg_comp",
    "bq27z561",
    "msm_eva",
    "sia91xx_dlkm",
    "sia91xx_tuning_dlkm",
];

/// Dense integer identifier for a module in [`ModuleGraph`].
pub type NodeId = u32;

/// Dependency edge kind between two modules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EdgeKind {
    /// Required hard dependency from `modules.dep`.
    Hard,
    /// Optional `pre:` soft dependency (runs before parent; failure does not block parent).
    SoftPre,
    /// Optional `post:` soft dependency (runs after parent finishes).
    SoftPost,
}

/// Runtime lifecycle state of a module node in the DAG.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeState {
    NotRequested,
    Blocklisted,
    Pending,
    InFlight,
    Loaded,
    Failed,
}

/// Scheduling priority wave. Lower numeric value = higher priority.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum WavePriority {
    Critical = 0,
    Normal = 1,
    Deferred = 2,
}

/// A single module node inside [`ModuleGraph`].
#[derive(Debug, Clone)]
pub struct ModuleNode {
    pub id: NodeId,
    pub name: String,
    pub path: String,
    pub options: ModuleOptions,
    /// Hard dependencies that must succeed before this node loads.
    pub hard_deps: Vec<NodeId>,
    /// Optional `pre:` soft dependencies scheduled before this node.
    pub pre_softdeps: Vec<NodeId>,
    /// Optional `post:` soft dependencies pulled in and scheduled after this node.
    pub post_softdeps: Vec<NodeId>,
    /// Outgoing edges `(dependent_node, kind)` notified when this node finishes.
    pub dependents: Vec<(NodeId, EdgeKind)>,
    /// Count of remaining unmet prerequisites in the active subgraph.
    pub unmet_deps: u32,
    /// Number of active direct dependents (fanout tie-breaker).
    pub active_fanout: u32,
    /// Scheduling wave (`Critical` for boot-critical targets & transitive deps).
    pub priority: WavePriority,
    /// Deterministic rank preserving `modules.load` order.
    pub order_rank: u32,
    /// Current node state.
    pub state: NodeState,
}

/// Priority-queue entry ordered by:
/// 1. `WavePriority::Critical` before `WavePriority::Normal`
/// 2. Higher active dependent fanout first (unblocks maximum downstream parallelism)
/// 3. Lower `order_rank` first (preserves `modules.load` ordering)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ReadyItem {
    priority: WavePriority,
    fanout: u32,
    order_rank: u32,
    id: NodeId,
}

impl Ord for ReadyItem {
    fn cmp(&self, other: &Self) -> Ordering {
        // BinaryHeap is a max-heap, so compare reversed for min-priority & min-rank,
        // and forward for max-fanout.
        Reverse(self.priority)
            .cmp(&Reverse(other.priority))
            .then_with(|| self.fanout.cmp(&other.fanout))
            .then_with(|| Reverse(self.order_rank).cmp(&Reverse(other.order_rank)))
            .then_with(|| Reverse(self.id).cmp(&Reverse(other.id)))
    }
}

impl PartialOrd for ReadyItem {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Recorded cycle edge broken during DAG sanitization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrokenCycleEdge {
    pub from: String,
    pub to: String,
    pub kind: EdgeKind,
}

/// Dependency DAG and priority-wave scheduler state.
#[derive(Debug)]
pub struct ModuleGraph {
    nodes: Vec<ModuleNode>,
    name_to_id: HashMap<String, NodeId>,
    /// Filtered, deduplicated non-blocklisted root module IDs in `modules.load` order.
    requested_roots: Vec<NodeId>,
    /// Modules from `modules.load` that were skipped because of blocklist.
    blocklisted_count: usize,
    /// Modules from `modules.load` not present in `modules.dep` (nor resolvable via alias).
    missing_from_dep: Vec<String>,
    /// Cycle edges broken during sanitization.
    cycles_broken: Vec<BrokenCycleEdge>,
    /// Priority-ordered ready queue of nodes with `unmet_deps == 0`.
    ready_heap: BinaryHeap<ReadyItem>,
    /// Whether `ready_heap` has been seeded for parallel execution.
    ready_seeded: bool,
    /// Number of currently `Pending` nodes (ready or waiting on deps).
    pending_count: usize,
    /// Number of currently `InFlight` nodes.
    in_flight_count: usize,
    /// Number of `Pending` or `InFlight` nodes whose priority is `Critical` or `Normal`.
    non_deferred_remaining: usize,
}

impl ModuleGraph {
    /// Builds a validated, cycle-free dependency DAG from `config`.
    pub fn build(config: &mut ModuleConfig, critical_modules: &[&str]) -> Self {
        Self::build_with_deferred(config, critical_modules, &[])
    }

    /// Builds a validated, cycle-free dependency DAG with both Wave 0 (`critical_modules`)
    /// and Wave 2 (`deferred_modules`).
    pub fn build_with_deferred(
        config: &mut ModuleConfig,
        critical_modules: &[&str],
        deferred_modules: &[&str],
    ) -> Self {
        let mut nodes = Vec::with_capacity(config.deps.len());
        let mut name_to_id = HashMap::with_capacity(config.deps.len());

        // 1. Create nodes from `modules.dep`.
        for dep_entry in &config.deps {
            let id = nodes.len() as NodeId;
            let opts = config
                .options
                .get(&dep_entry.name)
                .cloned()
                .unwrap_or_default();
            let is_bl = config.blocklist.contains(&dep_entry.name);
            name_to_id.insert(dep_entry.name.clone(), id);
            nodes.push(ModuleNode {
                id,
                name: dep_entry.name.clone(),
                path: dep_entry.path.clone(),
                options: opts,
                hard_deps: Vec::new(),
                pre_softdeps: Vec::new(),
                post_softdeps: Vec::new(),
                dependents: Vec::new(),
                unmet_deps: 0,
                active_fanout: 0,
                priority: WavePriority::Normal,
                order_rank: u32::MAX,
                state: if is_bl {
                    NodeState::Blocklisted
                } else {
                    NodeState::NotRequested
                },
            });
        }

        // 2. Wire hard dependencies from `modules.dep`.
        for (idx, dep_entry) in config.deps.iter().enumerate() {
            let mod_id = idx as NodeId;
            let mut seen_deps = HashSet::new();
            for dep_name in &dep_entry.dep_names {
                if let Some(&dep_id) = name_to_id.get(dep_name) {
                    if dep_id != mod_id && seen_deps.insert(dep_id) {
                        nodes[mod_id as usize].hard_deps.push(dep_id);
                    }
                }
            }
        }

        // 3. Propagate blocklist upward through hard dependencies:
        //    if any hard dependency of M is blocklisted, M itself is blocklisted.
        {
            let mut rev_hard: Vec<Vec<NodeId>> = vec![Vec::new(); nodes.len()];
            let mut queue = VecDeque::new();
            for node in &nodes {
                for &dep_id in &node.hard_deps {
                    rev_hard[dep_id as usize].push(node.id);
                }
                if node.state == NodeState::Blocklisted {
                    queue.push_back(node.id);
                }
            }
            while let Some(bl_id) = queue.pop_front() {
                for &dependent_id in &rev_hard[bl_id as usize] {
                    if nodes[dependent_id as usize].state != NodeState::Blocklisted {
                        nodes[dependent_id as usize].state = NodeState::Blocklisted;
                        queue.push_back(dependent_id);
                    }
                }
            }
        }

        // 4. Wire `pre:` and `post:` softdeps (respecting blocklist and ignoring built-ins
        //    not present in `modules.dep`).
        let softdeps = config.softdeps.clone();
        for rule in &softdeps {
            let Some(&mod_id) = name_to_id.get(&rule.module) else {
                continue;
            };
            if nodes[mod_id as usize].state == NodeState::Blocklisted {
                continue;
            }
            for pre_name in &rule.pre {
                let targets = resolve_node_ids(config, &name_to_id, pre_name);
                for pre_id in targets {
                    if pre_id == mod_id
                        || nodes[pre_id as usize].state == NodeState::Blocklisted
                        || nodes[mod_id as usize].hard_deps.contains(&pre_id)
                        || nodes[mod_id as usize].pre_softdeps.contains(&pre_id)
                    {
                        continue;
                    }
                    nodes[mod_id as usize].pre_softdeps.push(pre_id);
                }
            }
            for post_name in &rule.post {
                let targets = resolve_node_ids(config, &name_to_id, post_name);
                for post_id in targets {
                    if post_id == mod_id
                        || nodes[post_id as usize].state == NodeState::Blocklisted
                        || nodes[mod_id as usize].post_softdeps.contains(&post_id)
                    {
                        continue;
                    }
                    nodes[mod_id as usize].post_softdeps.push(post_id);
                }
            }
        }

        // 5. Resolve requested roots from `modules.load` (preserving order & respecting blocklist).
        let load_list = config.load_list.clone();
        let mut requested_roots = Vec::new();
        let mut seen_roots = HashSet::new();
        let mut blocklisted_count = 0usize;
        let mut missing_from_dep = Vec::new();

        for mod_name in &load_list {
            if config.blocklist.contains(mod_name) {
                blocklisted_count += 1;
                continue;
            }
            let ids = resolve_node_ids(config, &name_to_id, mod_name);
            if ids.is_empty() {
                missing_from_dep.push(mod_name.clone());
                continue;
            }
            let mut any_non_bl = false;
            for id in ids {
                if nodes[id as usize].state == NodeState::Blocklisted {
                    continue;
                }
                any_non_bl = true;
                if seen_roots.insert(id) {
                    requested_roots.push(id);
                }
            }
            if !any_non_bl {
                blocklisted_count += 1;
            }
        }

        // 6. Activate requested subgraph (roots + transitive hard deps, pre-softdeps, post-softdeps)
        //    and assign deterministic `order_rank`.
        let mut rank_counter = 0u32;
        let mut activate_queue = VecDeque::new();
        for &root_id in &requested_roots {
            if nodes[root_id as usize].state == NodeState::NotRequested {
                nodes[root_id as usize].state = NodeState::Pending;
                nodes[root_id as usize].order_rank = rank_counter;
                rank_counter = rank_counter.saturating_add(1);
                activate_queue.push_back(root_id);
            }
        }

        while let Some(cur) = activate_queue.pop_front() {
            let cur_rank = nodes[cur as usize].order_rank;
            let hard = nodes[cur as usize].hard_deps.clone();
            let pre = nodes[cur as usize].pre_softdeps.clone();
            let post = nodes[cur as usize].post_softdeps.clone();

            for dep_id in hard.into_iter().chain(pre).chain(post) {
                let st = nodes[dep_id as usize].state;
                if st == NodeState::NotRequested {
                    nodes[dep_id as usize].state = NodeState::Pending;
                    nodes[dep_id as usize].order_rank = cur_rank;
                    activate_queue.push_back(dep_id);
                } else if st == NodeState::Pending && cur_rank < nodes[dep_id as usize].order_rank {
                    nodes[dep_id as usize].order_rank = cur_rank;
                }
            }
        }

        // 7. Detect and break any cycles over the active subgraph (preferring to drop soft edges).
        let cycles_broken = sanitize_cycles(&mut nodes);

        // 8. Build reverse `dependents` adjacency list and compute `unmet_deps` + `active_fanout`.
        let mut pending_count = 0usize;
        for i in 0..nodes.len() {
            if nodes[i].state != NodeState::Pending {
                continue;
            }
            pending_count += 1;
            let id = i as NodeId;
            let hard = nodes[i].hard_deps.clone();
            let pre = nodes[i].pre_softdeps.clone();
            let post = nodes[i].post_softdeps.clone();

            for dep_id in hard {
                if nodes[dep_id as usize].state == NodeState::Pending {
                    nodes[dep_id as usize].dependents.push((id, EdgeKind::Hard));
                    nodes[dep_id as usize].active_fanout += 1;
                    nodes[i].unmet_deps += 1;
                }
            }
            for pre_id in pre {
                if nodes[pre_id as usize].state == NodeState::Pending {
                    nodes[pre_id as usize]
                        .dependents
                        .push((id, EdgeKind::SoftPre));
                    nodes[pre_id as usize].active_fanout += 1;
                    nodes[i].unmet_deps += 1;
                }
            }
            // For `post:` softdep: `id` runs BEFORE `post_id` (unless `post_id` already depends on `id`).
            for post_id in post {
                if nodes[post_id as usize].state == NodeState::Pending {
                    let already_edge = nodes[i]
                        .dependents
                        .iter()
                        .any(|&(target, _)| target == post_id);
                    if !already_edge {
                        nodes[i].dependents.push((post_id, EdgeKind::SoftPost));
                        nodes[i].active_fanout += 1;
                        nodes[post_id as usize].unmet_deps += 1;
                    }
                }
            }
        }

        // 9. Mark Boot-Critical Priority Wave 0 across critical targets and ALL transitive prereqs.
        let critical_set: HashSet<&str> = critical_modules.iter().copied().collect();
        let mut crit_queue = VecDeque::new();
        for node in &mut nodes {
            if node.state == NodeState::Pending && critical_set.contains(node.name.as_str()) {
                node.priority = WavePriority::Critical;
                crit_queue.push_back(node.id);
            }
        }
        while let Some(cur) = crit_queue.pop_front() {
            let hard = nodes[cur as usize].hard_deps.clone();
            let pre = nodes[cur as usize].pre_softdeps.clone();
            let post = nodes[cur as usize].post_softdeps.clone();
            for prereq in hard.into_iter().chain(pre).chain(post) {
                if nodes[prereq as usize].state == NodeState::Pending
                    && nodes[prereq as usize].priority != WavePriority::Critical
                {
                    nodes[prereq as usize].priority = WavePriority::Critical;
                    crit_queue.push_back(prereq);
                }
            }
        }

        // 10. Mark Deferred Wave 2 targets and their non-critical downstream dependents.
        if !deferred_modules.is_empty() {
            let deferred_set: HashSet<&str> = deferred_modules.iter().copied().collect();
            let mut def_queue = VecDeque::new();
            for node in &mut nodes {
                if node.state == NodeState::Pending
                    && node.priority != WavePriority::Critical
                    && deferred_set.contains(node.name.as_str())
                {
                    node.priority = WavePriority::Deferred;
                    def_queue.push_back(node.id);
                }
            }
            while let Some(cur) = def_queue.pop_front() {
                let deps = nodes[cur as usize].dependents.clone();
                for (dep_id, _kind) in deps {
                    let dep = &mut nodes[dep_id as usize];
                    if dep.state == NodeState::Pending && dep.priority == WavePriority::Normal {
                        dep.priority = WavePriority::Deferred;
                        def_queue.push_back(dep_id);
                    }
                }
            }
        }

        let non_deferred_remaining = nodes
            .iter()
            .filter(|n| n.state == NodeState::Pending && n.priority != WavePriority::Deferred)
            .count();

        Self {
            nodes,
            name_to_id,
            requested_roots,
            blocklisted_count,
            missing_from_dep,
            cycles_broken,
            ready_heap: BinaryHeap::new(),
            ready_seeded: false,
            pending_count,
            in_flight_count: 0,
            non_deferred_remaining,
        }
    }

    /// Returns the first non-blocklisted root module ID from `modules.load` (used for the
    /// synchronous directory compatibility probe check).
    #[inline]
    pub fn first_module_id(&self) -> Option<NodeId> {
        self.requested_roots.first().copied()
    }

    /// Returns all filtered root module IDs in `modules.load` order.
    #[inline]
    pub fn requested_roots(&self) -> &[NodeId] {
        &self.requested_roots
    }

    /// Returns the number of `modules.load` entries skipped due to blocklists.
    #[inline]
    pub fn blocklisted_count(&self) -> usize {
        self.blocklisted_count
    }

    /// Returns any `modules.load` entries that were not found in `modules.dep` or `modules.alias`.
    #[inline]
    pub fn missing_from_dep(&self) -> &[String] {
        &self.missing_from_dep
    }

    /// Returns cycle edges that were broken during DAG validation.
    #[inline]
    pub fn cycles_broken(&self) -> &[BrokenCycleEdge] {
        &self.cycles_broken
    }

    /// Returns total active nodes in the DAG.
    #[inline]
    pub fn active_node_count(&self) -> usize {
        self.pending_count + self.in_flight_count
    }

    /// Looks up a node by canonical name.
    #[inline]
    pub fn node_by_name(&self, name: &str) -> Option<&ModuleNode> {
        self.name_to_id
            .get(name)
            .map(|&id| &self.nodes[id as usize])
    }

    /// Returns immutable access to a node by ID.
    #[inline]
    pub fn node(&self, id: NodeId) -> &ModuleNode {
        &self.nodes[id as usize]
    }

    /// Returns an iterator over all nodes.
    #[inline]
    pub fn nodes(&self) -> &[ModuleNode] {
        &self.nodes
    }

    /// Computes a topological prerequisite chain ending at `target` (all pending hard deps
    /// and `pre:` softdeps before `target`, followed by `target` itself).
    /// Used for the synchronous `first_module` compatibility probe check.
    pub fn prerequisite_chain(&self, target: NodeId) -> Vec<NodeId> {
        let mut visited = HashSet::new();
        let mut order = Vec::new();
        let mut stack: Vec<(NodeId, bool)> = vec![(target, false)];

        while let Some((id, expanded)) = stack.pop() {
            if expanded {
                order.push(id);
                continue;
            }
            if !visited.insert(id) {
                continue;
            }
            let node = &self.nodes[id as usize];
            if node.state != NodeState::Pending {
                continue;
            }
            stack.push((id, true));
            // Push prerequisites in reverse so earlier ones pop first.
            for &pre in node.pre_softdeps.iter().rev() {
                if !visited.contains(&pre) && self.nodes[pre as usize].state == NodeState::Pending {
                    stack.push((pre, false));
                }
            }
            for &hard in node.hard_deps.iter().rev() {
                if !visited.contains(&hard) && self.nodes[hard as usize].state == NodeState::Pending
                {
                    stack.push((hard, false));
                }
            }
        }

        order
    }

    /// Seeds the priority heap with all currently `Pending` nodes that have `unmet_deps == 0`.
    pub fn seed_ready_queue(&mut self) {
        if self.ready_seeded {
            return;
        }
        self.ready_seeded = true;
        self.ready_heap.clear();
        for node in &self.nodes {
            if node.state == NodeState::Pending && node.unmet_deps == 0 {
                self.ready_heap.push(ReadyItem {
                    priority: node.priority,
                    fanout: node.active_fanout,
                    order_rank: node.order_rank,
                    id: node.id,
                });
            }
        }
    }

    /// Marks a specific `Pending` node as `InFlight` (used by the synchronous `first_module` probe).
    pub fn start_node(&mut self, id: NodeId) -> bool {
        let node = &mut self.nodes[id as usize];
        if node.state != NodeState::Pending {
            return false;
        }
        node.state = NodeState::InFlight;
        self.pending_count -= 1;
        self.in_flight_count += 1;
        true
    }

    /// Pops the highest-priority ready module and transitions it to `InFlight`.
    pub fn pop_next_ready(&mut self) -> Option<NodeId> {
        if !self.ready_seeded {
            self.seed_ready_queue();
        }
        while let Some(item) = self.ready_heap.pop() {
            let node = &mut self.nodes[item.id as usize];
            if node.state == NodeState::Pending && node.unmet_deps == 0 {
                node.state = NodeState::InFlight;
                self.pending_count -= 1;
                self.in_flight_count += 1;
                return Some(item.id);
            }
        }
        None
    }

    /// Marks `id` as successfully loaded (`Ok` or `EEXIST`), unblocking dependents whose
    /// prerequisites are now satisfied. Returns the number of newly ready nodes.
    pub fn mark_loaded(&mut self, id: NodeId) -> usize {
        let st = self.nodes[id as usize].state;
        if st == NodeState::InFlight {
            self.in_flight_count -= 1;
        } else if st == NodeState::Pending {
            self.pending_count -= 1;
        } else {
            return 0;
        }
        self.nodes[id as usize].state = NodeState::Loaded;
        if self.nodes[id as usize].priority != WavePriority::Deferred {
            self.non_deferred_remaining = self.non_deferred_remaining.saturating_sub(1);
        }

        let dependents = self.nodes[id as usize].dependents.clone();
        let mut newly_ready = 0usize;
        for (dep_id, _kind) in dependents {
            let dep_node = &mut self.nodes[dep_id as usize];
            if dep_node.state != NodeState::Pending {
                continue;
            }
            dep_node.unmet_deps = dep_node.unmet_deps.saturating_sub(1);
            if dep_node.unmet_deps == 0 {
                newly_ready += 1;
                if self.ready_seeded {
                    self.ready_heap.push(ReadyItem {
                        priority: dep_node.priority,
                        fanout: dep_node.active_fanout,
                        order_rank: dep_node.order_rank,
                        id: dep_node.id,
                    });
                }
            }
        }
        newly_ready
    }

    /// Marks `id` as failed.
    /// - Dependents linked via `EdgeKind::SoftPre` or `EdgeKind::SoftPost` are still unblocked!
    /// - Dependents linked via `EdgeKind::Hard` are cascaded to `Failed` (and returned in the
    ///   vector so callers can log them), and any soft-dependents of those cascaded nodes are
    ///   still unblocked.
    pub fn mark_failed(&mut self, id: NodeId) -> Vec<NodeId> {
        let st = self.nodes[id as usize].state;
        if st == NodeState::InFlight {
            self.in_flight_count -= 1;
        } else if st == NodeState::Pending {
            self.pending_count -= 1;
        } else {
            return Vec::new();
        }
        self.nodes[id as usize].state = NodeState::Failed;
        if self.nodes[id as usize].priority != WavePriority::Deferred {
            self.non_deferred_remaining = self.non_deferred_remaining.saturating_sub(1);
        }

        let mut cascaded_failures = Vec::new();
        let mut fail_queue = VecDeque::new();
        fail_queue.push_back(id);

        while let Some(failed_id) = fail_queue.pop_front() {
            let dependents = self.nodes[failed_id as usize].dependents.clone();
            for (dep_id, kind) in dependents {
                let dep_node = &mut self.nodes[dep_id as usize];
                if dep_node.state != NodeState::Pending {
                    continue;
                }
                match kind {
                    EdgeKind::SoftPre | EdgeKind::SoftPost => {
                        dep_node.unmet_deps = dep_node.unmet_deps.saturating_sub(1);
                        if dep_node.unmet_deps == 0 && self.ready_seeded {
                            self.ready_heap.push(ReadyItem {
                                priority: dep_node.priority,
                                fanout: dep_node.active_fanout,
                                order_rank: dep_node.order_rank,
                                id: dep_node.id,
                            });
                        }
                    }
                    EdgeKind::Hard => {
                        dep_node.state = NodeState::Failed;
                        self.pending_count -= 1;
                        if dep_node.priority != WavePriority::Deferred {
                            self.non_deferred_remaining =
                                self.non_deferred_remaining.saturating_sub(1);
                        }
                        cascaded_failures.push(dep_id);
                        fail_queue.push_back(dep_id);
                    }
                }
            }
        }

        cascaded_failures
    }

    /// Returns `true` when all `Critical` and `Normal` modules have finished loading or failed.
    #[inline]
    pub fn is_non_deferred_done(&self) -> bool {
        self.non_deferred_remaining == 0 || self.is_done()
    }

    /// Returns `true` when no nodes remain `Pending` or `InFlight`, OR when `InFlight == 0`
    /// and no ready nodes exist (guaranteed deadlock-free termination).
    #[inline]
    pub fn is_done(&self) -> bool {
        (self.pending_count == 0 && self.in_flight_count == 0)
            || (self.in_flight_count == 0 && self.ready_seeded && self.ready_heap.is_empty())
    }

    /// Returns `true` if there is at least one ready module waiting in the queue.
    #[inline]
    pub fn has_ready(&self) -> bool {
        !self.ready_heap.is_empty()
    }

    #[inline]
    pub fn pending_count(&self) -> usize {
        self.pending_count
    }

    #[inline]
    pub fn in_flight_count(&self) -> usize {
        self.in_flight_count
    }
}

/// Resolves a canonical module name to node IDs, consulting `modules.alias` lazily only on miss.
fn resolve_node_ids(
    config: &mut ModuleConfig,
    name_to_id: &HashMap<String, NodeId>,
    canonical_name: &str,
) -> Vec<NodeId> {
    if let Some(&id) = name_to_id.get(canonical_name) {
        return vec![id];
    }
    let aliased = config.resolve_aliases(canonical_name);
    let mut out = Vec::new();
    for target in aliased {
        if let Some(&id) = name_to_id.get(&target) {
            if !out.contains(&id) {
                out.push(id);
            }
        }
    }
    out
}

/// Iterative 3-color DFS over the active subgraph to detect and break dependency cycles.
///
/// Traverses directed prerequisite edges `u -> prereq` (`Hard`, `SoftPre`) and `post -> owner`
/// (`SoftPost`) so the resulting execution order is strictly a DAG. Breaks softdep edges first
/// when encountered in cycles; falls back to breaking hard back-edges only for corrupt `modules.dep`.
fn sanitize_cycles(nodes: &mut [ModuleNode]) -> Vec<BrokenCycleEdge> {
    let n = nodes.len();
    let mut broken = Vec::new();

    // Pass 1: sanitize hard + pre-softdep + post-softdep prerequisite graph.
    // Represent directed prerequisite edges for each active node `u`:
    //   `u` waits on `v` if `v in u.hard_deps`, `v in u.pre_softdeps`, or `u in v.post_softdeps`.
    // Wait: we first build a clean adjacency view of prerequisite edges `u -> (v, kind)`.
    let mut prereqs: Vec<Vec<(NodeId, EdgeKind)>> = vec![Vec::new(); n];
    for i in 0..n {
        if nodes[i].state != NodeState::Pending {
            continue;
        }
        // Order Hard edges first so DFS visits them first and is more likely to classify
        // a soft edge as the cycle-closing back-edge when both exist!
        for &d in &nodes[i].hard_deps {
            if nodes[d as usize].state == NodeState::Pending {
                prereqs[i].push((d, EdgeKind::Hard));
            }
        }
        for &d in &nodes[i].pre_softdeps {
            if nodes[d as usize].state == NodeState::Pending {
                prereqs[i].push((d, EdgeKind::SoftPre));
            }
        }
        for &post_id in &nodes[i].post_softdeps {
            if nodes[post_id as usize].state == NodeState::Pending {
                prereqs[post_id as usize].push((i as NodeId, EdgeKind::SoftPost));
            }
        }
    }

    // 0 = White (unvisited), 1 = Gray (on DFS stack), 2 = Black (finished).
    let mut color = vec![0u8; n];
    let mut edges_to_remove: Vec<(NodeId, NodeId, EdgeKind)> = Vec::new();

    for start in 0..n {
        if nodes[start].state != NodeState::Pending || color[start] != 0 {
            continue;
        }
        let mut stack: Vec<(usize, usize)> = vec![(start, 0)];
        color[start] = 1;

        while let Some((u, edge_idx)) = stack.last_mut() {
            let u_val = *u;
            if *edge_idx < prereqs[u_val].len() {
                let (v, kind) = prereqs[u_val][*edge_idx];
                *edge_idx += 1;
                let v_usize = v as usize;
                match color[v_usize] {
                    0 => {
                        color[v_usize] = 1;
                        stack.push((v_usize, 0));
                    }
                    1 => {
                        // Back-edge `u -> v` closes a cycle; drop this prerequisite edge.
                        edges_to_remove.push((u_val as NodeId, v, kind));
                    }
                    _ => {}
                }
            } else {
                color[u_val] = 2;
                stack.pop();
            }
        }
    }

    for (u, v, kind) in edges_to_remove {
        broken.push(BrokenCycleEdge {
            from: nodes[u as usize].name.clone(),
            to: nodes[v as usize].name.clone(),
            kind,
        });
        match kind {
            EdgeKind::Hard => {
                nodes[u as usize].hard_deps.retain(|&x| x != v);
            }
            EdgeKind::SoftPre => {
                nodes[u as usize].pre_softdeps.retain(|&x| x != v);
            }
            EdgeKind::SoftPost => {
                // `u` had post-prereq `v` because `v.post_softdeps` contained `u`.
                nodes[v as usize].post_softdeps.retain(|&x| x != u);
            }
        }
    }

    broken
}
