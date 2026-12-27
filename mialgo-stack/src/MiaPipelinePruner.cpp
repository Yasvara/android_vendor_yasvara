// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#define LOG_TAG "YasvaraMialgoPruner"

#include "mialgo_internal.h"
#include "mialgo_custom_abi.h"

#include <algorithm>
#include <set>

#include <log/log.h>

namespace mialgo2 {

namespace {
constexpr uint32_t kNodeMaskInplace = 1u << 0;
constexpr long kLowRamThresholdBytes = 8L * 1024L * 1024L * 1024L;
}  // namespace

PipelinePruner::PipelinePruner(const std::map<std::string, std::shared_ptr<MiaNode>>& nodeMap,
                               const PipelineInfo& rawPipeline,
                               const std::map<std::string, PipelineInfo>& featurePipelines,
                               bool isPreview)
    : mNodeMap(nodeMap),
      mRawPipeline(rawPipeline),
      mFeaturePipelines(featurePipelines),
      mIsPreview(isPreview) {}

void PipelinePruner::lookForDisableNodes(const MiaParams& params,
                                         std::vector<std::string>& disableNodes) {
    const bool isLowRam = (MiaUtil::getTotalRAM() < kLowRamThresholdBytes);
    for (const auto& [instName, item] : mRawPipeline.nodes) {
        if (!item.isEnable) {
            disableNodes.push_back(instName);
            continue;
        }
        if (mDisableNodeMask != 0 && (item.nodeMask & mDisableNodeMask) != 0) {
            disableNodes.push_back(instName);
            continue;
        }
        if (isLowRam && item.maxBufLowRam == 0 && item.maxBufHighRam > 0) {
            disableNodes.push_back(instName);
            continue;
        }
        auto it = mNodeMap.find(instName);
        if (it != mNodeMap.end() && it->second && !it->second->isEnable(params)) {
            disableNodes.push_back(instName);
        }
    }
}

void PipelinePruner::pipelinePortPrune(
        const std::map<std::string, std::set<DisablePort>>& disablePorts,
        PipelineInfo& pipeline) {
    if (disablePorts.empty()) return;
    std::vector<LinkItem> kept;
    kept.reserve(pipeline.links.size());
    for (auto& link : pipeline.links) {
        bool drop = false;
        if (auto it = disablePorts.find(link.srcNodeInstance); it != disablePorts.end()) {
            if (it->second.count(DisablePort{link.srcPortId, 1}) > 0) drop = true;
        }
        if (auto it = disablePorts.find(link.dstNodeInstance); it != disablePorts.end()) {
            if (it->second.count(DisablePort{link.dstPortId, 0}) > 0) drop = true;
        }
        if (!drop) kept.push_back(std::move(link));
    }
    pipeline.links = std::move(kept);
}

void PipelinePruner::pipelineNodePrune(
        const std::map<std::string, std::vector<ThroughPath>>& throughPaths,
        const std::set<std::string>& deleteNodes,
        PipelineInfo& pipeline) {
    if (throughPaths.empty() && deleteNodes.empty()) return;

    const size_t origCount = pipeline.links.size();
    std::vector<LinkItem> work = pipeline.links;
    std::vector<uint32_t> parent(origCount);
    for (size_t i = 0; i < origCount; ++i) parent[i] = static_cast<uint32_t>(i);

    // Multi-edge adjacency maps (supports fan-out & fan-in without dropping branches)
    std::map<std::string, std::map<int32_t, std::vector<uint32_t>>> inLinks;
    std::map<std::string, std::map<int32_t, std::vector<uint32_t>>> outLinks;
    for (size_t i = 0; i < origCount; ++i) {
        inLinks[work[i].dstNodeInstance][work[i].dstPortId].push_back(static_cast<uint32_t>(i));
        outLinks[work[i].srcNodeInstance][work[i].srcPortId].push_back(static_cast<uint32_t>(i));
    }

    auto makeMergedLink = [](const LinkItem& up, const LinkItem& down) -> LinkItem {
        LinkItem merged = up;
        merged.dstPortId = down.dstPortId;
        merged.dstNodeInstance = down.dstNodeInstance;
        if (!down.portFormats.empty()) merged.portFormats = down.portFormats;
        merged.bufferType = down.bufferType;
        if (merged.srcNodeInstance.find("SourceBuffer") != std::string::npos) {
            merged.linkType = LinkType::kSource;
        } else if (merged.dstNodeInstance.find("SinkBuffer") != std::string::npos) {
            merged.linkType = LinkType::kSink;
        } else {
            merged.linkType = LinkType::kNodeToNode;
        }
        return merged;
    };

    // Extra fan-out links created when 1 upstream edge fans out to multiple downstream edges
    std::vector<LinkItem> extraFanoutLinks;

    auto spliceEdgeList = [&](const std::vector<uint32_t>& ups,
                              const std::vector<uint32_t>& downs) {
        if (ups.empty() || downs.empty()) return;
        // Primary 1:1 splice uses union-find indirection (matches stock pipelineNodePrune)
        const uint32_t rUp0 = yasvara_mialgo_uf_find(parent.data(), parent.size(), ups[0]);
        const uint32_t rDown0 = yasvara_mialgo_uf_find(parent.data(), parent.size(), downs[0]);
        if (rUp0 != rDown0 && rUp0 < work.size() && rDown0 < work.size()) {
            LinkItem merged = makeMergedLink(work[rUp0], work[rDown0]);
            uint32_t newIdx = static_cast<uint32_t>(work.size());
            work.push_back(std::move(merged));
            parent.push_back(newIdx);
            yasvara_mialgo_uf_splice(parent.data(), parent.size(), rUp0, rDown0, newIdx);
        }
        // Any additional fan-out / fan-in pairs emit direct spliced links
        for (size_t ui = 0; ui < ups.size(); ++ui) {
            for (size_t di = 0; di < downs.size(); ++di) {
                if (ui == 0 && di == 0) continue;
                uint32_t ru = yasvara_mialgo_uf_find(parent.data(), parent.size(), ups[ui]);
                uint32_t rd = yasvara_mialgo_uf_find(parent.data(), parent.size(), downs[di]);
                if (ru != rd && ru < work.size() && rd < work.size()) {
                    extraFanoutLinks.push_back(makeMergedLink(work[ru], work[rd]));
                }
            }
        }
    };

    for (const auto& node : deleteNodes) {
        auto inIt = inLinks.find(node);
        auto outIt = outLinks.find(node);
        if (inIt == inLinks.end() || outIt == outLinks.end() ||
            inIt->second.empty() || outIt->second.empty()) {
            continue;
        }
        bool matchedAny = false;
        for (const auto& [inPort, upList] : inIt->second) {
            auto samePort = outIt->second.find(inPort);
            if (samePort != outIt->second.end()) {
                spliceEdgeList(upList, samePort->second);
                matchedAny = true;
            }
        }
        if (!matchedAny) {
            spliceEdgeList(inIt->second.begin()->second, outIt->second.begin()->second);
        }
    }

    for (const auto& [node, paths] : throughPaths) {
        auto inIt = inLinks.find(node);
        auto outIt = outLinks.find(node);
        if (inIt == inLinks.end() || outIt == outLinks.end()) continue;
        for (const auto& tp : paths) {
            auto u = inIt->second.find(tp.inPortId);
            auto d = outIt->second.find(tp.outPortId);
            if (u != inIt->second.end() && d != outIt->second.end()) {
                spliceEdgeList(u->second, d->second);
            }
        }
    }

    // Compaction pass: collect unique root indices across original links
    std::set<uint32_t> seen;
    std::vector<LinkItem> compacted;
    compacted.reserve(origCount + extraFanoutLinks.size());
    for (size_t i = 0; i < origCount; ++i) {
        uint32_t root = yasvara_mialgo_uf_find(parent.data(), parent.size(),
                                               static_cast<uint32_t>(i));
        if (seen.insert(root).second && root < work.size()) {
            if (deleteNodes.count(work[root].srcNodeInstance) == 0 &&
                deleteNodes.count(work[root].dstNodeInstance) == 0) {
                compacted.push_back(work[root]);
            }
        }
    }
    for (auto& extra : extraFanoutLinks) {
        if (deleteNodes.count(extra.srcNodeInstance) == 0 &&
            deleteNodes.count(extra.dstNodeInstance) == 0) {
            compacted.push_back(std::move(extra));
        }
    }

    pipeline.links = std::move(compacted);
    for (const auto& node : deleteNodes) {
        pipeline.nodes.erase(node);
    }
}

void PipelinePruner::insertInplaceMemcpyBridges(PipelineInfo& pipeline) {
    // Per Track 06: insert synthetic "newMemcpyInstance" if two adjacent active nodes
    // both set INPLACE_MODE (bit 0) and share a node-to-node link.
    std::vector<LinkItem> updated;
    updated.reserve(pipeline.links.size());
    uint32_t bridgeIdx = 0;

    for (const auto& link : pipeline.links) {
        if (link.linkType == LinkType::kNodeToNode) {
            auto srcIt = pipeline.nodes.find(link.srcNodeInstance);
            auto dstIt = pipeline.nodes.find(link.dstNodeInstance);
            if (srcIt != pipeline.nodes.end() && dstIt != pipeline.nodes.end() &&
                (srcIt->second.nodeMask & kNodeMaskInplace) != 0 &&
                (dstIt->second.nodeMask & kNodeMaskInplace) != 0) {
                std::string bridgeInst = (bridgeIdx == 0)
                                                 ? "newMemcpyInstance"
                                                 : ("newMemcpyInstance_" + std::to_string(bridgeIdx));
                ++bridgeIdx;
                NodeItem bridgeNode{};
                bridgeNode.nodeName = "com.xiaomi.plugin.memcpy";
                bridgeNode.nodeInstance = bridgeInst;
                bridgeNode.nodeMask = 0;
                bridgeNode.isEnable = true;
                pipeline.nodes[bridgeInst] = bridgeNode;

                LinkItem first = link;
                first.dstNodeInstance = bridgeInst;
                first.dstPortId = 0;
                LinkItem second = link;
                second.srcNodeInstance = bridgeInst;
                second.srcPortId = 0;
                updated.push_back(std::move(first));
                updated.push_back(std::move(second));
                continue;
            }
        }
        updated.push_back(link);
    }
    pipeline.links = std::move(updated);
}

bool PipelinePruner::checkPipelineLink(const PipelineInfo& pipeline) {
    // Validate acyclic DAG via Kahn topological sort & check all non-virtual node references
    std::map<std::string, int32_t> inDeg;
    std::map<std::string, std::vector<std::string>> adj;
    for (const auto& [inst, _] : pipeline.nodes) {
        inDeg[inst] = 0;
    }
    for (const auto& link : pipeline.links) {
        if (link.linkType == LinkType::kNodeToNode) {
            if (pipeline.nodes.find(link.srcNodeInstance) == pipeline.nodes.end() ||
                pipeline.nodes.find(link.dstNodeInstance) == pipeline.nodes.end()) {
                return false;
            }
            adj[link.srcNodeInstance].push_back(link.dstNodeInstance);
            inDeg[link.dstNodeInstance] += 1;
        }
    }
    std::deque<std::string> q;
    for (const auto& [inst, deg] : inDeg) {
        if (deg == 0) q.push_back(inst);
    }
    size_t visited = 0;
    while (!q.empty()) {
        std::string cur = std::move(q.front());
        q.pop_front();
        ++visited;
        if (auto it = adj.find(cur); it != adj.end()) {
            for (const auto& nxt : it->second) {
                if (--inDeg[nxt] == 0) q.push_back(nxt);
            }
        }
    }
    return visited == pipeline.nodes.size();
}

int32_t PipelinePruner::rebuildLinks(const MiaParams& params,
                                     PipelineInfo& outPipeline,
                                     uint32_t opMode,
                                     const std::vector<MiaFrameInfo>& frameInfos,
                                     std::string& outCacheKey) {
    std::vector<std::string> disableNodes;
    lookForDisableNodes(params, disableNodes);

    std::map<std::string, std::vector<ThroughPath>> throughPaths;
    std::map<std::string, std::set<DisablePort>> disablePorts;

    // Invoke QcomPrunerCustomization hooks if libmialgoengine_custom.so is loaded and metadata is present
    auto& adapter = CustomizationAdapter::load();
    if (adapter.isLoaded() && params.appMeta) {
        if (auto* custom = static_cast<QcomPrunerCustomization*>(adapter.getPrunerCustomization())) {
            int flag = 0;
            custom->disablePortSelect(mIsPreview, mRawPipeline.pipelineName,
                                      params.appMeta, opMode, disablePorts, flag);
            std::string extraParam;
            custom->nodeBypassRuleSelect(mIsPreview, mRawPipeline.pipelineName,
                                         params.appMeta, extraParam,
                                         throughPaths, disablePorts);
            std::vector<MiaFrameInfo> mutableFrames = frameInfos;
            custom->disableNodeByCustomization(mRawPipeline.pipelineName, params.appMeta,
                                               disableNodes, mutableFrames);
        }
    }

    std::set<std::string> deleteNodeSet(disableNodes.begin(), disableNodes.end());

    outCacheKey = mRawPipeline.pipelineName;
    for (const auto& d : deleteNodeSet) {
        outCacheKey.push_back('|');
        outCacheKey += d;
    }

    {
        std::lock_guard<std::mutex> lk(mCacheMutex);
        auto it = mTopologyCache.find(outCacheKey);
        if (it != mTopologyCache.end()) {
            outPipeline = it->second;
            return MIAS_OK;
        }
    }

    outPipeline = mRawPipeline;
    pipelinePortPrune(disablePorts, outPipeline);
    pipelineNodePrune(throughPaths, deleteNodeSet, outPipeline);
    insertInplaceMemcpyBridges(outPipeline);

    {
        std::lock_guard<std::mutex> lk(mCacheMutex);
        mTopologyCache[outCacheKey] = outPipeline;
    }
    return MIAS_OK;
}

}  // namespace mialgo2
