// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0
//
// Stock-compatible hierarchical indentation-tree config parser
// (`open_and_decode_config_file`) for Xiaomi THP panel INI files.

#include "thp_hal_novatek.h"

#include <unistd.h>

#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace thp::hal {
namespace {

constexpr size_t kMaxLineBytes = 5120;  // Stock 0x1400 fgets buffer

inline bool IsTrimSpace(char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

std::string_view TrimView(std::string_view s) {
    while (!s.empty() && IsTrimSpace(s.front())) {
        s.remove_prefix(1);
    }
    while (!s.empty() && IsTrimSpace(s.back())) {
        s.remove_suffix(1);
    }
    return s;
}

std::string StripComment(std::string_view line) {
    const size_t hash_pos = line.find('#');
    if (hash_pos != std::string_view::npos) {
        line = line.substr(0, hash_pos);
    }
    return std::string(line);
}

char* DupString(std::string_view sv) {
    char* p = static_cast<char*>(std::malloc(sv.size() + 1));
    if (p == nullptr) {
        return nullptr;
    }
    std::memcpy(p, sv.data(), sv.size());
    p[sv.size()] = '\0';
    return p;
}

config_node_t* AllocNode(int32_t line_num, int32_t indent, std::string_view key) {
    auto* node = static_cast<config_node_t*>(std::calloc(1, sizeof(config_node_t)));
    if (node == nullptr) {
        return nullptr;
    }
    node->line_num = line_num;
    node->indent = indent;
    node->key = DupString(key);
    if (node->key == nullptr) {
        std::free(node);
        return nullptr;
    }
    return node;
}

bool ValidateKey(std::string_view key) {
    if (key.empty()) {
        return false;
    }
    for (char c : key) {
        if (c == '.' || IsTrimSpace(c)) {
            return false;
        }
    }
    return true;
}

bool HasSiblingWithKey(const config_node_t* parent, std::string_view key) {
    for (const config_node_t* ch = parent->first_child; ch != nullptr;
         ch = ch->next_sibling) {
        if (ch->key != nullptr && key == ch->key) {
            return true;
        }
    }
    return false;
}

void AppendChild(config_node_t* parent, config_node_t* child) {
    child->parent = parent;
    if (parent->first_child == nullptr) {
        parent->first_child = child;
        return;
    }
    config_node_t* cur = parent->first_child;
    while (cur->next_sibling != nullptr) {
        cur = cur->next_sibling;
    }
    cur->next_sibling = child;
}

bool ParseIntToken(std::string_view tok, int32_t& out_val) {
    tok = TrimView(tok);
    if (tok.empty()) {
        return false;
    }
    std::string tmp(tok);
    char* endptr = nullptr;
    long v = std::strtol(tmp.c_str(), &endptr, 10);
    if (endptr == tmp.c_str() || *endptr != '\0') {
        return false;
    }
    out_val = static_cast<int32_t>(v);
    return true;
}

bool ParseIntArrayValue(std::string_view val, int32_t*& out_arr, int32_t& out_len) {
    // Expects "{v1, v2, ...}" with no empty elements before '}'.
    if (val.size() < 2 || val.front() != '{' || val.back() != '}') {
        return false;
    }
    std::string_view inner = TrimView(val.substr(1, val.size() - 2));
    if (inner.empty()) {
        return false;
    }

    std::vector<int32_t> values;
    values.reserve(100);

    size_t start = 0;
    while (start <= inner.size()) {
        size_t comma = inner.find(',', start);
        std::string_view tok = (comma == std::string_view::npos)
                                   ? inner.substr(start)
                                   : inner.substr(start, comma - start);
        int32_t v = 0;
        if (!ParseIntToken(tok, v)) {
            return false;
        }
        values.push_back(v);
        if (comma == std::string_view::npos) {
            break;
        }
        start = comma + 1;
    }

    auto* arr = static_cast<int32_t*>(
        std::malloc(values.size() * sizeof(int32_t)));
    if (arr == nullptr) {
        return false;
    }
    std::memcpy(arr, values.data(), values.size() * sizeof(int32_t));
    out_arr = arr;
    out_len = static_cast<int32_t>(values.size());
    return true;
}

bool ValidateNoEmptyGroups(const config_node_t* node) {
    if (node == nullptr) {
        return true;
    }
    for (const config_node_t* ch = node->first_child; ch != nullptr;
         ch = ch->next_sibling) {
        const bool has_value = (ch->str_val != nullptr || ch->arr_val != nullptr);
        if (!has_value && ch->first_child == nullptr) {
            return false;
        }
        if (!ValidateNoEmptyGroups(ch)) {
            return false;
        }
    }
    return true;
}

config_node_t* ParseConfigStream(std::istream& in) {
    config_node_t* root = AllocNode(0, -1, "root");
    if (root == nullptr) {
        return nullptr;
    }

    std::vector<config_node_t*> stack;
    stack.push_back(root);

    std::string raw_line;
    int32_t line_num = 0;

    while (std::getline(in, raw_line)) {
        ++line_num;
        if (raw_line.size() > kMaxLineBytes) {
            free_config_tree(root);
            return nullptr;
        }

        std::string cleaned = StripComment(raw_line);
        std::string_view trimmed = TrimView(cleaned);
        if (trimmed.empty()) {
            continue;
        }

        // Compute indentation: leading '\t' adds +1; spaces must be multiple of 4.
        int32_t indent = 0;
        size_t space_count = 0;
        size_t idx = 0;
        while (idx < cleaned.size()) {
            if (cleaned[idx] == '\t') {
                if ((space_count & 3U) != 0U) {
                    free_config_tree(root);
                    return nullptr;
                }
                indent += static_cast<int32_t>(space_count / 4U) + 1;
                space_count = 0;
                ++idx;
            } else if (cleaned[idx] == ' ') {
                ++space_count;
                ++idx;
            } else {
                break;
            }
        }
        if ((space_count & 3U) != 0U) {
            free_config_tree(root);
            return nullptr;
        }
        indent += static_cast<int32_t>(space_count / 4U);

        // Handle '\' line continuation (concatenates trimmed subsequent lines).
        std::string logical_line(TrimView(std::string_view(cleaned).substr(idx)));
        while (!logical_line.empty() && logical_line.back() == '\\') {
            logical_line.pop_back();
            std::string next_raw;
            if (!std::getline(in, next_raw)) {
                break;
            }
            ++line_num;
            if (next_raw.size() > kMaxLineBytes) {
                free_config_tree(root);
                return nullptr;
            }
            std::string next_clean = StripComment(next_raw);
            std::string_view next_trim = TrimView(next_clean);
            logical_line.append(next_trim.data(), next_trim.size());
        }

        // Pop stack until top has indent == current_indent - 1.
        while (!stack.empty() && stack.back()->indent >= indent) {
            stack.pop_back();
        }
        if (stack.empty() || stack.back()->indent != indent - 1) {
            free_config_tree(root);
            return nullptr;
        }
        config_node_t* parent = stack.back();
        // A leaf node cannot have children.
        if (parent->str_val != nullptr || parent->arr_val != nullptr) {
            free_config_tree(root);
            return nullptr;
        }

        const size_t eq_pos = logical_line.find('=');
        if (eq_pos == std::string::npos) {
            // Group / parent node.
            std::string_view key = TrimView(logical_line);
            if (!ValidateKey(key) || HasSiblingWithKey(parent, key)) {
                free_config_tree(root);
                return nullptr;
            }
            config_node_t* node = AllocNode(line_num, indent, key);
            if (node == nullptr) {
                free_config_tree(root);
                return nullptr;
            }
            AppendChild(parent, node);
            stack.push_back(node);
        } else {
            // Leaf node: key = value.
            std::string_view key = TrimView(std::string_view(logical_line).substr(0, eq_pos));
            std::string_view val = TrimView(std::string_view(logical_line).substr(eq_pos + 1));
            if (!ValidateKey(key) || val.empty() || HasSiblingWithKey(parent, key)) {
                free_config_tree(root);
                return nullptr;
            }

            config_node_t* node = AllocNode(line_num, indent, key);
            if (node == nullptr) {
                free_config_tree(root);
                return nullptr;
            }

            if (val.front() == '{') {
                if (!ParseIntArrayValue(val, node->arr_val, node->arr_len)) {
                    free_config_tree(node);
                    free_config_tree(root);
                    return nullptr;
                }
            } else {
                // Scalar value must not contain internal whitespace.
                for (char c : val) {
                    if (IsTrimSpace(c)) {
                        free_config_tree(node);
                        free_config_tree(root);
                        return nullptr;
                    }
                }
                node->str_val = DupString(val);
                if (node->str_val == nullptr) {
                    free_config_tree(node);
                    free_config_tree(root);
                    return nullptr;
                }
            }
            AppendChild(parent, node);
            stack.push_back(node);
        }
    }

    if (!ValidateNoEmptyGroups(root)) {
        free_config_tree(root);
        return nullptr;
    }

    return root;
}

const config_node_t* FindNodeByDotPath(const config_node_t* root,
                                       std::string_view dot_path) {
    if (root == nullptr || dot_path.empty()) {
        return nullptr;
    }
    const config_node_t* cur = root;
    size_t start = 0;
    while (start < dot_path.size()) {
        size_t dot = dot_path.find('.', start);
        std::string_view seg = (dot == std::string_view::npos)
                                   ? dot_path.substr(start)
                                   : dot_path.substr(start, dot - start);
        if (seg.empty()) {
            return nullptr;
        }
        const config_node_t* found = nullptr;
        for (const config_node_t* ch = cur->first_child; ch != nullptr;
             ch = ch->next_sibling) {
            if (ch->key != nullptr && seg == ch->key) {
                found = ch;
                break;
            }
        }
        if (found == nullptr) {
            return nullptr;
        }
        cur = found;
        if (dot == std::string_view::npos) {
            break;
        }
        start = dot + 1;
    }
    return cur;
}

const config_node_t* CGetNode(const config_node_t* tree, const char* path) {
    if (tree == nullptr || path == nullptr) {
        return nullptr;
    }
    return FindNodeByDotPath(tree, path);
}

int32_t CGetIntConfig(const config_node_t* tree, const char* path,
                      int32_t default_val) {
    const config_node_t* node = CGetNode(tree, path);
    if (node == nullptr || node->str_val == nullptr) {
        return default_val;
    }
    int32_t val = default_val;
    if (std::sscanf(node->str_val, "%d", &val) == 1) {
        return val;
    }
    return default_val;
}

int32_t CGetIntArrayConfig(const config_node_t* tree, const char* path,
                           int32_t* expected_len, int32_t* out_buf) {
    if (expected_len == nullptr || out_buf == nullptr) {
        return -1;
    }
    const config_node_t* node = CGetNode(tree, path);
    if (node == nullptr || node->arr_val == nullptr ||
        node->arr_len != *expected_len) {
        return -1;
    }
    std::memcpy(out_buf, node->arr_val,
                static_cast<size_t>(node->arr_len) * sizeof(int32_t));
    return 0;
}

int32_t CGetStringConfig(const config_node_t* tree, const char* path,
                         char* out_buf, size_t buf_len,
                         const char* default_str) {
    if (out_buf == nullptr || buf_len == 0) {
        return -1;
    }
    const config_node_t* node = CGetNode(tree, path);
    const char* src = (node != nullptr && node->str_val != nullptr)
                          ? node->str_val
                          : (default_str != nullptr ? default_str : "");
    std::snprintf(out_buf, buf_len, "%s", src);
    return 0;
}

const config_file_interface_t kConfigFileInterface = {
    .get_node = CGetNode,
    .get_int_config = CGetIntConfig,
    .get_int_array_config = CGetIntArrayConfig,
    .get_string_config = CGetStringConfig,
};

}  // namespace

std::string MakeVendorOverlayFilename(std::string_view cfg_name) {
    const size_t dot = cfg_name.rfind('.');
    if (dot == std::string_view::npos) {
        return std::string(cfg_name) + "_vendor";
    }
    std::string result;
    result.reserve(cfg_name.size() + 7);
    result.append(cfg_name.substr(0, dot));
    result.append("_vendor");
    result.append(cfg_name.substr(dot));
    return result;
}

ThpConfigTree::~ThpConfigTree() {
    free_config_tree(root_);
    root_ = nullptr;
}

ThpConfigTree::ThpConfigTree(ThpConfigTree&& other) noexcept
    : root_(other.root_) {
    other.root_ = nullptr;
}

ThpConfigTree& ThpConfigTree::operator=(ThpConfigTree&& other) noexcept {
    if (this != &other) {
        free_config_tree(root_);
        root_ = other.root_;
        other.root_ = nullptr;
    }
    return *this;
}

bool ThpConfigTree::LoadFromFile(const std::string& path) {
    config_node_t* parsed = open_and_decode_config_file(path.c_str());
    if (parsed == nullptr) {
        return false;
    }
    free_config_tree(root_);
    root_ = parsed;
    return true;
}

bool ThpConfigTree::LoadFromString(std::string_view content) {
    std::istringstream iss{std::string(content)};
    config_node_t* parsed = ParseConfigStream(iss);
    if (parsed == nullptr) {
        return false;
    }
    free_config_tree(root_);
    root_ = parsed;
    return true;
}

bool ThpConfigTree::LoadByPanelConfigName(
    std::string_view cfg_name,
    std::string* resolved_path_out,
    std::string* vendor_overlay_path_out,
    const std::vector<std::string>& search_dirs) {
    if (cfg_name.empty()) {
        return false;
    }

    std::vector<std::string> dirs = search_dirs;
    if (dirs.empty()) {
        dirs = {"/odm/firmware", "/vendor/firmware", "."};
    }

    std::string main_path;
    for (const auto& dir : dirs) {
        std::string candidate = dir;
        if (!candidate.empty() && candidate.back() != '/') {
            candidate.push_back('/');
        }
        candidate.append(cfg_name);
        if (::access(candidate.c_str(), R_OK) == 0) {
            main_path = std::move(candidate);
            break;
        }
    }
    if (main_path.empty()) {
        return false;
    }

    if (!LoadFromFile(main_path)) {
        return false;
    }

    if (resolved_path_out != nullptr) {
        *resolved_path_out = main_path;
    }

    if (vendor_overlay_path_out != nullptr) {
        vendor_overlay_path_out->clear();
        const std::string vendor_name = MakeVendorOverlayFilename(cfg_name);
        for (const auto& dir : dirs) {
            std::string candidate = dir;
            if (!candidate.empty() && candidate.back() != '/') {
                candidate.push_back('/');
            }
            candidate.append(vendor_name);
            if (::access(candidate.c_str(), R_OK) == 0) {
                *vendor_overlay_path_out = std::move(candidate);
                break;
            }
        }
    }
    return true;
}

const config_node_t* ThpConfigTree::GetNode(std::string_view dot_path) const {
    return FindNodeByDotPath(root_, dot_path);
}

int32_t ThpConfigTree::GetInt(std::string_view dot_path,
                              int32_t default_val) const {
    const config_node_t* node = GetNode(dot_path);
    if (node == nullptr || node->str_val == nullptr) {
        return default_val;
    }
    int32_t val = default_val;
    if (std::sscanf(node->str_val, "%d", &val) == 1) {
        return val;
    }
    return default_val;
}

bool ThpConfigTree::GetIntArray(std::string_view dot_path,
                                std::vector<int32_t>& out) const {
    const config_node_t* node = GetNode(dot_path);
    if (node == nullptr || node->arr_val == nullptr || node->arr_len <= 0) {
        return false;
    }
    out.assign(node->arr_val, node->arr_val + node->arr_len);
    return true;
}

std::string ThpConfigTree::GetString(std::string_view dot_path,
                                     std::string_view default_val) const {
    const config_node_t* node = GetNode(dot_path);
    if (node == nullptr || node->str_val == nullptr) {
        return std::string(default_val);
    }
    return std::string(node->str_val);
}

HalConfigParams ThpConfigTree::ExtractHalParams() const {
    HalConfigParams p{};

    std::vector<int32_t> ver;
    if (GetIntArray("project_infor.ini_file_version", ver) && ver.size() == 4) {
        for (size_t i = 0; i < 4; ++i) {
            p.ini_file_version[i] = ver[i];
        }
    }

    p.project_vendor_id = GetInt("project_infor.project_vendor_id", 0);
    p.ic_vendor_id = GetInt("project_infor.ic_vendor_id", 0);
    p.frame_data_type = GetInt("project_infor.frame_data_type", 2);
    p.point_filter_small_thd =
        GetInt("point_filter.point_filter.point_filter_small_thd",
               p.project_vendor_id == kPanelVendorTianma ? 450 : 400);

    p.dims.hal_col_num = static_cast<uint8_t>(GetInt("hw.hal_col_num", 40));
    p.dims.hal_row_num = static_cast<uint8_t>(GetInt("hw.hal_row_num", 18));
    p.dims.hal_node_num = GetInt("hw.hal_node_num", 720);
    p.dims.hal_snode_num = GetInt("hw.hal_snode_num", 58);
    p.dims.hal_nnode_num = GetInt("hw.hal_nnode_num", 240);
    p.dims.stylus_num_col1 = static_cast<uint8_t>(GetInt("stylus.stylus_num_col1", 8));
    p.dims.stylus_num_row1 = static_cast<uint8_t>(GetInt("stylus.stylus_num_row1", 60));
    p.dims.stylus_num_col2 = static_cast<uint8_t>(GetInt("stylus.stylus_num_col2", 40));
    p.dims.stylus_num_row2 = static_cast<uint8_t>(GetInt("stylus.stylus_num_row2", 12));

    p.display_x_resolution = GetInt("hw.display_x_resolution", 1280);
    p.display_y_resolution = GetInt("hw.display_y_resolution", 2772);
    p.scan_freq_num = GetInt("hw.scan_freq_num", 3);
    p.kb_raw_normalize = GetInt("hw.kb_raw_normalize", 0);
    p.big_little_convert = GetInt("hw.big_little_convert", 0);
    p.cpu_mask = GetInt("hw.cpu_mask", 0xE);

    p.ic_rate_normal = GetInt("report_rate.ic_rate_normal", 120);
    p.rate_normal = GetInt("report_rate.rate_normal", 120);
    p.ic_rate_game = GetInt("report_rate.ic_rate_game", 240);
    p.rate_game = GetInt("report_rate.rate_game", 480);
    p.ic_rate_game_super = GetInt("report_rate.ic_rate_game_super", 240);
    p.rate_game_super = GetInt("report_rate.rate_game_super", 480);
    p.ic_rate_vsync = GetInt("report_rate.ic_rate_vsync", 60);
    p.rate_vsync = GetInt("report_rate.rate_vsync", 60);
    p.dynamic_fps_report = GetInt("report_rate.dynamic_fps_report", 0);
    p.low_fps_limit = GetInt("report_rate.low_fps_limit", 70);
    p.use_report_timer = GetInt("report_rate.use_report_timer", 1);
    p.camera_rate_mode = GetInt("report_rate.camera_rate_mode", 0);

    p.idle_normal = GetInt("idle_time.idle_normal", 1000);
    p.idle_glove = GetInt("idle_time.idle_glove", 2000);
    p.idle_game = GetInt("idle_time.idle_game", 30000);
    p.doze_time_game_performance = GetInt("idle_time.doze_time_game_performance", 0);

    p.game_idle_thd = GetInt("threshold1.game_idle_thd", 0);
    p.set_ic_cmd = GetInt("interface_for_vendor.set_ic_cmd", 0);
    p.get_ic_cmd = GetInt("interface_for_vendor.get_ic_cmd", 0);

    return p;
}

config_node_t* ThpConfigTree::release_raw() {
    config_node_t* r = root_;
    root_ = nullptr;
    return r;
}

}  // namespace thp::hal

// ============================================================================
// Exported C ABI: open_and_decode_config_file / free_config_tree / interface
// ============================================================================

extern "C" config_node_t* open_and_decode_config_file(const char* path) {
    if (path == nullptr || path[0] == '\0') {
        return nullptr;
    }
    std::ifstream ifs(path);
    if (!ifs.is_open()) {
        return nullptr;
    }
    return thp::hal::ParseConfigStream(ifs);
}

extern "C" void free_config_tree(config_node_t* root) {
    if (root == nullptr) {
        return;
    }
    config_node_t* ch = root->first_child;
    while (ch != nullptr) {
        config_node_t* next = ch->next_sibling;
        free_config_tree(ch);
        ch = next;
    }
    std::free(root->key);
    std::free(root->str_val);
    std::free(root->arr_val);
    std::free(root);
}

extern "C" const config_file_interface_t* get_config_file_interface(void) {
    return &thp::hal::kConfigFileInterface;
}
