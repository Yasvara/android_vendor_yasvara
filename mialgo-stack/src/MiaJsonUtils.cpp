// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#define LOG_TAG "YasvaraMialgoJson"

#include "mialgo_internal.h"

#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <log/log.h>

namespace mialgo2 {

namespace {

struct JsonVal {
    enum class Type { kNull, kBool, kNumber, kString, kArray, kObject };
    Type type = Type::kNull;
    bool bval = false;
    int64_t ival = 0;
    std::string sval;
    std::vector<JsonVal> arr;
    std::map<std::string, JsonVal> obj;

    const JsonVal* get(const char* key) const {
        if (type != Type::kObject) return nullptr;
        auto it = obj.find(key);
        return (it != obj.end()) ? &it->second : nullptr;
    }
};

class Parser {
  public:
    explicit Parser(const std::string& s) : mStr(s) {}

    bool parse(JsonVal& out) {
        skipWs();
        return parseValue(out);
    }

  private:
    void skipWs() {
        while (mPos < mStr.size()) {
            char c = mStr[mPos];
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
                ++mPos;
            } else if (c == '/' && mPos + 1 < mStr.size() && mStr[mPos + 1] == '/') {
                mPos += 2;
                while (mPos < mStr.size() && mStr[mPos] != '\n') ++mPos;
            } else if (c == '/' && mPos + 1 < mStr.size() && mStr[mPos + 1] == '*') {
                mPos += 2;
                while (mPos + 1 < mStr.size() &&
                       !(mStr[mPos] == '*' && mStr[mPos + 1] == '/')) {
                    ++mPos;
                }
                if (mPos + 1 < mStr.size()) mPos += 2;
            } else {
                break;
            }
        }
    }

    bool parseValue(JsonVal& out) {
        skipWs();
        if (mPos >= mStr.size()) return false;
        char c = mStr[mPos];
        if (c == '{') return parseObject(out);
        if (c == '[') return parseArray(out);
        if (c == '"') {
            out.type = JsonVal::Type::kString;
            return parseString(out.sval);
        }
        if (c == 't' && mStr.compare(mPos, 4, "true") == 0) {
            mPos += 4;
            out.type = JsonVal::Type::kBool;
            out.bval = true;
            return true;
        }
        if (c == 'f' && mStr.compare(mPos, 5, "false") == 0) {
            mPos += 5;
            out.type = JsonVal::Type::kBool;
            out.bval = false;
            return true;
        }
        if (c == 'n' && mStr.compare(mPos, 4, "null") == 0) {
            mPos += 4;
            out.type = JsonVal::Type::kNull;
            return true;
        }
        if (c == '-' || std::isdigit(static_cast<unsigned char>(c))) {
            return parseNumber(out);
        }
        return false;
    }

    bool parseString(std::string& out) {
        if (mPos >= mStr.size() || mStr[mPos] != '"') return false;
        ++mPos;
        out.clear();
        while (mPos < mStr.size()) {
            char c = mStr[mPos++];
            if (c == '"') return true;
            if (c == '\\' && mPos < mStr.size()) {
                char esc = mStr[mPos++];
                switch (esc) {
                    case '"': out.push_back('"'); break;
                    case '\\': out.push_back('\\'); break;
                    case '/': out.push_back('/'); break;
                    case 'n': out.push_back('\n'); break;
                    case 'r': out.push_back('\r'); break;
                    case 't': out.push_back('\t'); break;
                    default: out.push_back(esc); break;
                }
            } else {
                out.push_back(c);
            }
        }
        return false;
    }

    bool parseNumber(JsonVal& out) {
        size_t start = mPos;
        if (mStr[mPos] == '-') ++mPos;
        while (mPos < mStr.size() && std::isdigit(static_cast<unsigned char>(mStr[mPos]))) ++mPos;
        if (mPos < mStr.size() && mStr[mPos] == '.') {
            ++mPos;
            while (mPos < mStr.size() && std::isdigit(static_cast<unsigned char>(mStr[mPos]))) ++mPos;
        }
        if (mPos < mStr.size() && (mStr[mPos] == 'e' || mStr[mPos] == 'E')) {
            ++mPos;
            if (mPos < mStr.size() && (mStr[mPos] == '+' || mStr[mPos] == '-')) ++mPos;
            while (mPos < mStr.size() && std::isdigit(static_cast<unsigned char>(mStr[mPos]))) ++mPos;
        }
        out.type = JsonVal::Type::kNumber;
        out.ival = std::strtoll(mStr.c_str() + start, nullptr, 10);
        return true;
    }

    bool parseArray(JsonVal& out) {
        ++mPos;  // '['
        out.type = JsonVal::Type::kArray;
        skipWs();
        if (mPos < mStr.size() && mStr[mPos] == ']') {
            ++mPos;
            return true;
        }
        while (mPos < mStr.size()) {
            JsonVal elem;
            if (!parseValue(elem)) return false;
            out.arr.push_back(std::move(elem));
            skipWs();
            if (mPos < mStr.size() && mStr[mPos] == ',') {
                ++mPos;
                continue;
            }
            if (mPos < mStr.size() && mStr[mPos] == ']') {
                ++mPos;
                return true;
            }
            return false;
        }
        return false;
    }

    bool parseObject(JsonVal& out) {
        ++mPos;  // '{'
        out.type = JsonVal::Type::kObject;
        skipWs();
        if (mPos < mStr.size() && mStr[mPos] == '}') {
            ++mPos;
            return true;
        }
        while (mPos < mStr.size()) {
            skipWs();
            std::string key;
            if (!parseString(key)) return false;
            skipWs();
            if (mPos >= mStr.size() || mStr[mPos] != ':') return false;
            ++mPos;
            JsonVal val;
            if (!parseValue(val)) return false;
            out.obj.emplace(std::move(key), std::move(val));
            skipWs();
            if (mPos < mStr.size() && mStr[mPos] == ',') {
                ++mPos;
                continue;
            }
            if (mPos < mStr.size() && mStr[mPos] == '}') {
                ++mPos;
                return true;
            }
            return false;
        }
        return false;
    }

    const std::string& mStr;
    size_t mPos = 0;
};

uint32_t parseFormatName(const std::string& name) {
    if (name == "YUV420_NV12" || name == "YUV_420_888" || name == "YUV420") return 0x23;
    if (name == "YUV420_NV21" || name == "NV21") return 0x11;
    if (name == "BLOB" || name == "JPEG") return 0x21;
    if (name == "IMPL_DEFINED" || name == "IMPLEMENTATION_DEFINED") return 0x22;
    if (name == "RAW16") return 0x20;
    if (name == "RAW10") return 0x25;
    if (name == "RAW12") return 0x26;
    if (name == "RAW14") return 0x29;
    if (name == "P010" || name == "YUV_P010") return 0x36;
    if (name == "Y8") return 0x20203859;
    if (name == "Y16") return 0x20363159;
    if (name == "TP10" || name == "UBWC") return 0x7ffffffc;
    if (name == "RGBA8888" || name == "RGBA_8888") return 0x01;
    return 0x23;
}

int64_t parseIntOrString(const JsonVal* v, int64_t fallback = 0) {
    if (!v) return fallback;
    if (v->type == JsonVal::Type::kNumber) return v->ival;
    if (v->type == JsonVal::Type::kBool) return v->bval ? 1 : 0;
    if (v->type == JsonVal::Type::kString && !v->sval.empty()) {
        return std::strtoll(v->sval.c_str(), nullptr, 0);
    }
    return fallback;
}

LinkType classifyLink(const std::string& src, const std::string& dst) {
    if (src.find("SourceBuffer") != std::string::npos) return LinkType::kSource;
    if (dst.find("SinkBuffer") != std::string::npos) return LinkType::kSink;
    return LinkType::kNodeToNode;
}

}  // namespace

bool MJsonUtils::readFile(const std::string& path, std::string& out) {
    FILE* f = std::fopen(path.c_str(), "rb");
    if (!f) return false;
    std::fseek(f, 0, SEEK_END);
    long sz = std::ftell(f);
    if (sz < 0) {
        std::fclose(f);
        return false;
    }
    std::fseek(f, 0, SEEK_SET);
    out.resize(static_cast<size_t>(sz));
    size_t read = std::fread(out.data(), 1, out.size(), f);
    std::fclose(f);
    out.resize(read);
    return true;
}

bool MJsonUtils::parseJson2Struct(const std::string& jsonStr, PipelineInfo& out) {
    JsonVal root;
    Parser p(jsonStr);
    if (!p.parse(root) || root.type != JsonVal::Type::kObject) {
        ALOGE("MJsonUtils::parseJson2Struct: failed to parse pipeline JSON");
        return false;
    }

    if (const auto* pn = root.get("PipelineName")) {
        out.pipelineName = pn->sval;
    }

    if (const auto* nodesList = root.get("NodesList")) {
        if (const auto* nodes = nodesList->get("Node"); nodes && nodes->type == JsonVal::Type::kArray) {
            for (const auto& n : nodes->arr) {
                NodeItem item;
                if (const auto* v = n.get("NodeName")) item.nodeName = v->sval;
                if (const auto* v = n.get("NodeInstance")) item.nodeInstance = v->sval;
                if (const auto* props = n.get("NodeProperty");
                    props && props->type == JsonVal::Type::kArray) {
                    for (const auto& prop : props->arr) {
                        const auto* k = prop.get("NodePropertyName");
                        const auto* val = prop.get("NodePropertyValue");
                        if (!k || !val) continue;
                        if (k->sval == "NodeMask") {
                            item.nodeMask = static_cast<uint32_t>(parseIntOrString(val));
                        } else if (k->sval == "NodeMaskExt") {
                            item.nodeMaskExt = static_cast<uint32_t>(parseIntOrString(val));
                        } else if (k->sval == "MaxBufferCount") {
                            item.maxBufLowRam = static_cast<uint32_t>(parseIntOrString(val));
                            item.maxBufHighRam = item.maxBufLowRam;
                        } else if (k->sval == "MaxBufferCountLowRam") {
                            item.maxBufLowRam = static_cast<uint32_t>(parseIntOrString(val));
                        } else if (k->sval == "MaxBufferCountHighRam") {
                            item.maxBufHighRam = static_cast<uint32_t>(parseIntOrString(val));
                        } else if (k->sval == "IsEnable") {
                            item.isEnable = (parseIntOrString(val, 1) != 0);
                        }
                    }
                }
                if (!item.nodeInstance.empty()) {
                    out.nodes[item.nodeInstance] = std::move(item);
                }
            }
        }
    }

    if (const auto* linkages = root.get("PortLinkages")) {
        if (const auto* links = linkages->get("Link"); links && links->type == JsonVal::Type::kArray) {
            for (const auto& l : links->arr) {
                LinkItem item;
                if (const auto* sp = l.get("SrcPort")) {
                    if (const auto* v = sp->get("PortId")) item.srcPortId = static_cast<int32_t>(parseIntOrString(v));
                    if (const auto* v = sp->get("NodeInstance")) item.srcNodeInstance = v->sval;
                    if (const auto* v = sp->get("PortFormat")) {
                        item.portFormats.push_back(parseFormatName(v->sval));
                    }
                    if (const auto* vf = sp->get("PortFormats"); vf && vf->type == JsonVal::Type::kArray) {
                        for (const auto& f : vf->arr) {
                            if (f.type == JsonVal::Type::kString) {
                                item.portFormats.push_back(parseFormatName(f.sval));
                            }
                        }
                    }
                    if (const auto* v = sp->get("BufferType")) {
                        item.bufferType = (v->sval == "Gralloc") ? 0 : 1;
                    }
                }
                if (const auto* dp = l.get("DstPort")) {
                    if (const auto* v = dp->get("PortId")) item.dstPortId = static_cast<int32_t>(parseIntOrString(v));
                    if (const auto* v = dp->get("NodeInstance")) item.dstNodeInstance = v->sval;
                    if (const auto* v = dp->get("PortFormat")) {
                        item.portFormats.push_back(parseFormatName(v->sval));
                    }
                    if (const auto* vf = dp->get("PortFormats"); vf && vf->type == JsonVal::Type::kArray) {
                        for (const auto& f : vf->arr) {
                            if (f.type == JsonVal::Type::kString) {
                                item.portFormats.push_back(parseFormatName(f.sval));
                            }
                        }
                    }
                    if (const auto* v = dp->get("BufferType")) {
                        item.bufferType = (v->sval == "Gralloc") ? 0 : 1;
                    }
                }
                item.linkType = classifyLink(item.srcNodeInstance, item.dstNodeInstance);
                out.links.push_back(std::move(item));
            }
        }
    }

    if (const auto* fpl = root.get("FeaturePipelineList");
        fpl && fpl->type == JsonVal::Type::kArray) {
        for (const auto& entry : fpl->arr) {
            if (entry.type == JsonVal::Type::kString) {
                out.featurePipelineFiles.push_back(entry.sval);
            } else if (const auto* f = entry.get("FeaturePipelineFile")) {
                out.featurePipelineFiles.push_back(f->sval);
            }
        }
    }

    return true;
}

}  // namespace mialgo2
