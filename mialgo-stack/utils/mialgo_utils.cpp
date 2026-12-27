// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

// Clean-room replacement for `libmialgo_utils.so` (Yasvara OS / SM8735).
// Provides ABI-exact cJSON v1.3.2 (64-byte node, bitflag types) and BMP I/O
// consumed by 23+ Xiaomi/QTI bokeh, DIS, HIS, segmentation, and AI plugins.

#include "mialgo_utils_abi.h"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <string>
#include <vector>

namespace {

void* (*gMalloc)(size_t) = std::malloc;
void (*gFree)(void*) = std::free;
thread_local const char* gErrorPtr = nullptr;

cJSON* allocItem() {
    auto* item = static_cast<cJSON*>(gMalloc(sizeof(cJSON)));
    if (item != nullptr) {
        std::memset(item, 0, sizeof(cJSON));
    }
    return item;
}

char* dupStr(const char* s) {
    if (s == nullptr) return nullptr;
    size_t len = std::strlen(s) + 1;
    char* out = static_cast<char*>(gMalloc(len));
    if (out != nullptr) {
        std::memcpy(out, s, len);
    }
    return out;
}

int strCaseCmp(const char* a, const char* b) {
    if (a == nullptr) return (b == nullptr) ? 0 : -1;
    if (b == nullptr) return 1;
    while (*a != '\0' && *b != '\0') {
        int ca = std::tolower(static_cast<unsigned char>(*a));
        int cb = std::tolower(static_cast<unsigned char>(*b));
        if (ca != cb) return ca - cb;
        ++a;
        ++b;
    }
    return std::tolower(static_cast<unsigned char>(*a)) -
           std::tolower(static_cast<unsigned char>(*b));
}

const char* skipWs(const char* p) {
    while (p != nullptr && *p != '\0' && static_cast<unsigned char>(*p) <= 32) {
        ++p;
    }
    return p;
}

const char* parseValue(cJSON* item, const char* p, int depth);

const char* parseStringRaw(const char* p, std::string& out) {
    if (*p != '\"') {
        gErrorPtr = p;
        return nullptr;
    }
    ++p;
    out.clear();
    while (*p != '\0' && *p != '\"') {
        if (*p == '\\') {
            ++p;
            if (*p == '\0') {
                gErrorPtr = p;
                return nullptr;
            }
            switch (*p) {
                case '\"': out.push_back('\"'); break;
                case '\\': out.push_back('\\'); break;
                case '/':  out.push_back('/');  break;
                case 'b':  out.push_back('\b'); break;
                case 'f':  out.push_back('\f'); break;
                case 'n':  out.push_back('\n'); break;
                case 'r':  out.push_back('\r'); break;
                case 't':  out.push_back('\t'); break;
                case 'u': {
                    unsigned int cp = 0;
                    for (int i = 0; i < 4; ++i) {
                        ++p;
                        if (!std::isxdigit(static_cast<unsigned char>(*p))) {
                            gErrorPtr = p;
                            return nullptr;
                        }
                        cp <<= 4;
                        if (*p >= '0' && *p <= '9') cp |= static_cast<unsigned int>(*p - '0');
                        else if (*p >= 'a' && *p <= 'f') cp |= static_cast<unsigned int>(*p - 'a' + 10);
                        else cp |= static_cast<unsigned int>(*p - 'A' + 10);
                    }
                    if (cp < 0x80u) {
                        out.push_back(static_cast<char>(cp));
                    } else if (cp < 0x800u) {
                        out.push_back(static_cast<char>(0xC0u | (cp >> 6)));
                        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
                    } else {
                        out.push_back(static_cast<char>(0xE0u | (cp >> 12)));
                        out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
                        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
                    }
                    break;
                }
                default:
                    out.push_back(*p);
                    break;
            }
            ++p;
        } else {
            out.push_back(*p++);
        }
    }
    if (*p != '\"') {
        gErrorPtr = p;
        return nullptr;
    }
    return p + 1;
}

const char* parseNumber(cJSON* item, const char* p) {
    char* end = nullptr;
    double val = std::strtod(p, &end);
    if (end == p) {
        gErrorPtr = p;
        return nullptr;
    }
    item->type = cJSON_Number;
    item->valuedouble = val;
    if (val >= static_cast<double>(std::numeric_limits<int>::max())) {
        item->valueint = std::numeric_limits<int>::max();
    } else if (val <= static_cast<double>(std::numeric_limits<int>::min())) {
        item->valueint = std::numeric_limits<int>::min();
    } else {
        item->valueint = static_cast<int>(val);
    }
    return end;
}

const char* parseArray(cJSON* item, const char* p, int depth) {
    if (*p != '[' || depth > 512) {
        gErrorPtr = p;
        return nullptr;
    }
    item->type = cJSON_Array;
    p = skipWs(p + 1);
    if (*p == ']') return p + 1;

    cJSON* prev = nullptr;
    while (true) {
        cJSON* child = allocItem();
        if (child == nullptr) return nullptr;
        if (prev == nullptr) {
            item->child = child;
        } else {
            prev->next = child;
            child->prev = prev;
        }
        prev = child;

        p = skipWs(parseValue(child, skipWs(p), depth + 1));
        if (p == nullptr) return nullptr;
        if (*p == ',') {
            p = skipWs(p + 1);
            continue;
        }
        if (*p == ']') return p + 1;
        gErrorPtr = p;
        return nullptr;
    }
}

const char* parseObject(cJSON* item, const char* p, int depth) {
    if (*p != '{' || depth > 512) {
        gErrorPtr = p;
        return nullptr;
    }
    item->type = cJSON_Object;
    p = skipWs(p + 1);
    if (*p == '}') return p + 1;

    cJSON* prev = nullptr;
    while (true) {
        std::string key;
        p = skipWs(parseStringRaw(skipWs(p), key));
        if (p == nullptr || *p != ':') {
            gErrorPtr = p;
            return nullptr;
        }
        cJSON* child = allocItem();
        if (child == nullptr) return nullptr;
        child->string = dupStr(key.c_str());
        if (prev == nullptr) {
            item->child = child;
        } else {
            prev->next = child;
            child->prev = prev;
        }
        prev = child;

        p = skipWs(parseValue(child, skipWs(p + 1), depth + 1));
        if (p == nullptr) return nullptr;
        if (*p == ',') {
            p = skipWs(p + 1);
            continue;
        }
        if (*p == '}') return p + 1;
        gErrorPtr = p;
        return nullptr;
    }
}

const char* parseValue(cJSON* item, const char* p, int depth) {
    if (p == nullptr) return nullptr;
    if (std::strncmp(p, "null", 4) == 0) {
        item->type = cJSON_NULL;
        return p + 4;
    }
    if (std::strncmp(p, "false", 5) == 0) {
        item->type = cJSON_False;
        return p + 5;
    }
    if (std::strncmp(p, "true", 4) == 0) {
        item->type = cJSON_True;
        item->valueint = 1;
        return p + 4;
    }
    if (*p == '\"') {
        std::string s;
        const char* next = parseStringRaw(p, s);
        if (next == nullptr) return nullptr;
        item->type = cJSON_String;
        item->valuestring = dupStr(s.c_str());
        return next;
    }
    if (*p == '-' || (*p >= '0' && *p <= '9')) {
        return parseNumber(item, p);
    }
    if (*p == '[') return parseArray(item, p, depth);
    if (*p == '{') return parseObject(item, p, depth);
    gErrorPtr = p;
    return nullptr;
}

void appendEscapedString(std::string& out, const char* s) {
    out.push_back('\"');
    if (s != nullptr) {
        for (const unsigned char* p = reinterpret_cast<const unsigned char*>(s); *p != '\0'; ++p) {
            switch (*p) {
                case '\"': out += "\\\""; break;
                case '\\': out += "\\\\"; break;
                case '\b': out += "\\b"; break;
                case '\f': out += "\\f"; break;
                case '\n': out += "\\n"; break;
                case '\r': out += "\\r"; break;
                case '\t': out += "\\t"; break;
                default:
                    if (*p < 32) {
                        char buf[8];
                        std::snprintf(buf, sizeof(buf), "\\u%04x", *p);
                        out += buf;
                    } else {
                        out.push_back(static_cast<char>(*p));
                    }
                    break;
            }
        }
    }
    out.push_back('\"');
}

void serializeValue(const cJSON* item, std::string& out, int depth, bool fmt) {
    if (item == nullptr) {
        out += "null";
        return;
    }
    int baseType = item->type & 0xFF;
    switch (baseType) {
        case cJSON_NULL:
            out += "null";
            break;
        case cJSON_False:
            out += "false";
            break;
        case cJSON_True:
            out += "true";
            break;
        case cJSON_Number: {
            char buf[64];
            double d = item->valuedouble;
            if (std::isnan(d) || std::isinf(d)) {
                out += "null";
            } else if (d == static_cast<double>(item->valueint) &&
                       d <= static_cast<double>(std::numeric_limits<int>::max()) &&
                       d >= static_cast<double>(std::numeric_limits<int>::min())) {
                std::snprintf(buf, sizeof(buf), "%d", item->valueint);
                out += buf;
            } else {
                std::snprintf(buf, sizeof(buf), "%.15g", d);
                out += buf;
            }
            break;
        }
        case cJSON_String:
            appendEscapedString(out, item->valuestring);
            break;
        case cJSON_Raw:
            out += (item->valuestring != nullptr) ? item->valuestring : "";
            break;
        case cJSON_Array: {
            out.push_back('[');
            for (const cJSON* c = item->child; c != nullptr; c = c->next) {
                if (c != item->child) {
                    out.push_back(',');
                    if (fmt) out.push_back(' ');
                }
                serializeValue(c, out, depth + 1, fmt);
            }
            out.push_back(']');
            break;
        }
        case cJSON_Object: {
            out.push_back('{');
            if (fmt && item->child != nullptr) out.push_back('\n');
            for (const cJSON* c = item->child; c != nullptr; c = c->next) {
                if (fmt) out.append(static_cast<size_t>(depth + 1), '\t');
                appendEscapedString(out, c->string);
                out.push_back(':');
                if (fmt) out.push_back('\t');
                serializeValue(c, out, depth + 1, fmt);
                if (c->next != nullptr) out.push_back(',');
                if (fmt) out.push_back('\n');
            }
            if (fmt && item->child != nullptr) out.append(static_cast<size_t>(depth), '\t');
            out.push_back('}');
            break;
        }
        default:
            out += "null";
            break;
    }
}

cJSON* createReference(const cJSON* item) {
    cJSON* ref = allocItem();
    if (ref == nullptr) return nullptr;
    std::memcpy(ref, item, sizeof(cJSON));
    ref->string = nullptr;
    ref->type |= cJSON_IsReference;
    ref->next = ref->prev = nullptr;
    return ref;
}

// ---------------------------------------------------------------------------
// BMP helpers (packed little-endian headers)
// ---------------------------------------------------------------------------
#pragma pack(push, 1)
struct BmpFileHeader {
    uint16_t bfType;
    uint32_t bfSize;
    uint16_t bfReserved1;
    uint16_t bfReserved2;
    uint32_t bfOffBits;
};

struct BmpInfoHeader {
    uint32_t biSize;
    int32_t biWidth;
    int32_t biHeight;
    uint16_t biPlanes;
    uint16_t biBitCount;
    uint32_t biCompression;
    uint32_t biSizeImage;
    int32_t biXPelsPerMeter;
    int32_t biYPelsPerMeter;
    uint32_t biClrUsed;
    uint32_t biClrImportant;
};
#pragma pack(pop)

constexpr uint16_t kBmpMagic = 0x4D42;  // "BM"

}  // namespace

extern "C" {

const char* cJSON_Version(void) {
    return "1.3.2";
}

void cJSON_InitHooks(cJSON_Hooks* hooks) {
    if (hooks == nullptr) {
        gMalloc = std::malloc;
        gFree = std::free;
        return;
    }
    gMalloc = (hooks->malloc_fn != nullptr) ? hooks->malloc_fn : std::malloc;
    gFree = (hooks->free_fn != nullptr) ? hooks->free_fn : std::free;
}

const char* cJSON_GetErrorPtr(void) {
    return gErrorPtr;
}

cJSON* cJSON_ParseWithOpts(const char* value,
                           const char** return_parse_end,
                           int require_null_terminated) {
    gErrorPtr = nullptr;
    if (value == nullptr) return nullptr;
    cJSON* root = allocItem();
    if (root == nullptr) return nullptr;
    const char* end = parseValue(root, skipWs(value), 0);
    if (end == nullptr) {
        cJSON_Delete(root);
        return nullptr;
    }
    if (require_null_terminated) {
        end = skipWs(end);
        if (*end != '\0') {
            gErrorPtr = end;
            cJSON_Delete(root);
            return nullptr;
        }
    }
    if (return_parse_end != nullptr) *return_parse_end = end;
    return root;
}

cJSON* cJSON_Parse(const char* value) {
    return cJSON_ParseWithOpts(value, nullptr, 0);
}

char* cJSON_Print(const cJSON* item) {
    if (item == nullptr) return nullptr;
    std::string out;
    serializeValue(item, out, 0, true);
    return dupStr(out.c_str());
}

char* cJSON_PrintUnformatted(const cJSON* item) {
    if (item == nullptr) return nullptr;
    std::string out;
    serializeValue(item, out, 0, false);
    return dupStr(out.c_str());
}

char* cJSON_PrintBuffered(const cJSON* item, int prebuffer, int fmt) {
    if (item == nullptr || prebuffer < 0) return nullptr;
    std::string out;
    out.reserve(static_cast<size_t>(prebuffer));
    serializeValue(item, out, 0, fmt != 0);
    return dupStr(out.c_str());
}

int cJSON_PrintPreallocated(cJSON* item, char* buf, const int len, const int fmt) {
    if (item == nullptr || buf == nullptr || len <= 0) return 0;
    std::string out;
    serializeValue(item, out, 0, fmt != 0);
    if (out.size() + 1 > static_cast<size_t>(len)) return 0;
    std::memcpy(buf, out.c_str(), out.size() + 1);
    return 1;
}

void cJSON_Delete(cJSON* c) {
    while (c != nullptr) {
        cJSON* next = c->next;
        if (!(c->type & cJSON_IsReference) && c->child != nullptr) {
            cJSON_Delete(c->child);
        }
        if (!(c->type & cJSON_IsReference) && c->valuestring != nullptr) {
            gFree(c->valuestring);
        }
        if (!(c->type & cJSON_StringIsConst) && c->string != nullptr) {
            gFree(c->string);
        }
        gFree(c);
        c = next;
    }
}

int cJSON_GetArraySize(const cJSON* array) {
    if (array == nullptr) return 0;
    int count = 0;
    for (const cJSON* c = array->child; c != nullptr; c = c->next) {
        ++count;
    }
    return count;
}

cJSON* cJSON_GetArrayItem(const cJSON* array, int item) {
    if (array == nullptr || item < 0) return nullptr;
    cJSON* c = array->child;
    while (c != nullptr && item > 0) {
        c = c->next;
        --item;
    }
    return c;
}

cJSON* cJSON_GetObjectItem(const cJSON* object, const char* string) {
    if (object == nullptr || string == nullptr) return nullptr;
    for (cJSON* c = object->child; c != nullptr; c = c->next) {
        if (c->string != nullptr && strCaseCmp(c->string, string) == 0) {
            return c;
        }
    }
    return nullptr;
}

int cJSON_HasObjectItem(const cJSON* object, const char* string) {
    return cJSON_GetObjectItem(object, string) != nullptr ? 1 : 0;
}

cJSON* cJSON_CreateNull(void) {
    cJSON* item = allocItem();
    if (item != nullptr) item->type = cJSON_NULL;
    return item;
}

cJSON* cJSON_CreateTrue(void) {
    cJSON* item = allocItem();
    if (item != nullptr) {
        item->type = cJSON_True;
        item->valueint = 1;
    }
    return item;
}

cJSON* cJSON_CreateFalse(void) {
    cJSON* item = allocItem();
    if (item != nullptr) item->type = cJSON_False;
    return item;
}

cJSON* cJSON_CreateBool(int b) {
    return b ? cJSON_CreateTrue() : cJSON_CreateFalse();
}

cJSON* cJSON_CreateNumber(double num) {
    cJSON* item = allocItem();
    if (item != nullptr) {
        item->type = cJSON_Number;
        cJSON_SetNumberHelper(item, num);
    }
    return item;
}

cJSON* cJSON_CreateString(const char* string) {
    cJSON* item = allocItem();
    if (item != nullptr) {
        item->type = cJSON_String;
        item->valuestring = dupStr(string);
        if (string != nullptr && item->valuestring == nullptr) {
            gFree(item);
            return nullptr;
        }
    }
    return item;
}

cJSON* cJSON_CreateRaw(const char* raw) {
    cJSON* item = allocItem();
    if (item != nullptr) {
        item->type = cJSON_Raw;
        item->valuestring = dupStr(raw);
        if (raw != nullptr && item->valuestring == nullptr) {
            gFree(item);
            return nullptr;
        }
    }
    return item;
}

cJSON* cJSON_CreateArray(void) {
    cJSON* item = allocItem();
    if (item != nullptr) item->type = cJSON_Array;
    return item;
}

cJSON* cJSON_CreateObject(void) {
    cJSON* item = allocItem();
    if (item != nullptr) item->type = cJSON_Object;
    return item;
}

cJSON* cJSON_CreateIntArray(const int* numbers, int count) {
    if (numbers == nullptr || count < 0) return nullptr;
    cJSON* arr = cJSON_CreateArray();
    for (int i = 0; i < count && arr != nullptr; ++i) {
        cJSON_AddItemToArray(arr, cJSON_CreateNumber(numbers[i]));
    }
    return arr;
}

cJSON* cJSON_CreateFloatArray(const float* numbers, int count) {
    if (numbers == nullptr || count < 0) return nullptr;
    cJSON* arr = cJSON_CreateArray();
    for (int i = 0; i < count && arr != nullptr; ++i) {
        cJSON_AddItemToArray(arr, cJSON_CreateNumber(numbers[i]));
    }
    return arr;
}

cJSON* cJSON_CreateDoubleArray(const double* numbers, int count) {
    if (numbers == nullptr || count < 0) return nullptr;
    cJSON* arr = cJSON_CreateArray();
    for (int i = 0; i < count && arr != nullptr; ++i) {
        cJSON_AddItemToArray(arr, cJSON_CreateNumber(numbers[i]));
    }
    return arr;
}

cJSON* cJSON_CreateStringArray(const char** strings, int count) {
    if (strings == nullptr || count < 0) return nullptr;
    cJSON* arr = cJSON_CreateArray();
    for (int i = 0; i < count && arr != nullptr; ++i) {
        cJSON_AddItemToArray(arr, cJSON_CreateString(strings[i]));
    }
    return arr;
}

void cJSON_AddItemToArray(cJSON* array, cJSON* item) {
    if (array == nullptr || item == nullptr) return;
    cJSON* c = array->child;
    if (c == nullptr) {
        array->child = item;
        item->prev = nullptr;
        item->next = nullptr;
    } else {
        while (c->next != nullptr) c = c->next;
        c->next = item;
        item->prev = c;
        item->next = nullptr;
    }
}

void cJSON_AddItemToObject(cJSON* object, const char* string, cJSON* item) {
    if (object == nullptr || string == nullptr || item == nullptr) return;
    char* dup = dupStr(string);
    if (dup == nullptr) return;
    if (!(item->type & cJSON_StringIsConst) && item->string != nullptr) {
        gFree(item->string);
    }
    item->string = dup;
    item->type &= ~cJSON_StringIsConst;
    cJSON_AddItemToArray(object, item);
}

void cJSON_AddItemToObjectCS(cJSON* object, const char* string, cJSON* item) {
    if (object == nullptr || string == nullptr || item == nullptr) return;
    if (!(item->type & cJSON_StringIsConst) && item->string != nullptr && item->string != string) {
        gFree(item->string);
    }
    item->string = const_cast<char*>(string);
    item->type |= cJSON_StringIsConst;
    cJSON_AddItemToArray(object, item);
}

void cJSON_AddItemReferenceToArray(cJSON* array, cJSON* item) {
    if (array == nullptr || item == nullptr) return;
    cJSON_AddItemToArray(array, createReference(item));
}

void cJSON_AddItemReferenceToObject(cJSON* object, const char* string, cJSON* item) {
    if (object == nullptr || string == nullptr || item == nullptr) return;
    cJSON_AddItemToObject(object, string, createReference(item));
}

cJSON* cJSON_DetachItemFromArray(cJSON* array, int which) {
    cJSON* c = cJSON_GetArrayItem(array, which);
    if (c == nullptr) return nullptr;
    if (c->prev != nullptr) c->prev->next = c->next;
    if (c->next != nullptr) c->next->prev = c->prev;
    if (c == array->child) array->child = c->next;
    c->prev = c->next = nullptr;
    return c;
}

void cJSON_DeleteItemFromArray(cJSON* array, int which) {
    cJSON_Delete(cJSON_DetachItemFromArray(array, which));
}

cJSON* cJSON_DetachItemFromObject(cJSON* object, const char* string) {
    if (object == nullptr || string == nullptr) return nullptr;
    int i = 0;
    for (cJSON* c = object->child; c != nullptr; c = c->next, ++i) {
        if (c->string != nullptr && strCaseCmp(c->string, string) == 0) {
            return cJSON_DetachItemFromArray(object, i);
        }
    }
    return nullptr;
}

void cJSON_DeleteItemFromObject(cJSON* object, const char* string) {
    cJSON_Delete(cJSON_DetachItemFromObject(object, string));
}

void cJSON_InsertItemInArray(cJSON* array, int which, cJSON* newitem) {
    if (array == nullptr || newitem == nullptr || which < 0) return;
    cJSON* c = array->child;
    while (c != nullptr && which > 0) {
        c = c->next;
        --which;
    }
    if (c == nullptr) {
        cJSON_AddItemToArray(array, newitem);
        return;
    }
    newitem->next = c;
    newitem->prev = c->prev;
    c->prev = newitem;
    if (c == array->child) array->child = newitem;
    else newitem->prev->next = newitem;
}

void cJSON_ReplaceItemInArray(cJSON* array, int which, cJSON* newitem) {
    if (array == nullptr || newitem == nullptr || which < 0) return;
    cJSON* c = cJSON_GetArrayItem(array, which);
    if (c == nullptr || c == newitem) return;
    newitem->next = c->next;
    newitem->prev = c->prev;
    if (newitem->next != nullptr) newitem->next->prev = newitem;
    if (c == array->child) array->child = newitem;
    else newitem->prev->next = newitem;
    c->next = c->prev = nullptr;
    cJSON_Delete(c);
}

void cJSON_ReplaceItemInObject(cJSON* object, const char* string, cJSON* newitem) {
    if (object == nullptr || string == nullptr || newitem == nullptr) return;
    int i = 0;
    for (cJSON* c = object->child; c != nullptr; c = c->next, ++i) {
        if (c->string != nullptr && strCaseCmp(c->string, string) == 0) {
            char* dup = dupStr(string);
            if (dup == nullptr) return;
            if (!(newitem->type & cJSON_StringIsConst) && newitem->string != nullptr) {
                gFree(newitem->string);
            }
            newitem->string = dup;
            newitem->type &= ~cJSON_StringIsConst;
            cJSON_ReplaceItemInArray(object, i, newitem);
            return;
        }
    }
}

cJSON* cJSON_Duplicate(const cJSON* item, int recurse) {
    if (item == nullptr) return nullptr;
    cJSON* dup = allocItem();
    if (dup == nullptr) return nullptr;
    dup->type = item->type & (~cJSON_IsReference);
    dup->valueint = item->valueint;
    dup->valuedouble = item->valuedouble;
    if (item->valuestring != nullptr) dup->valuestring = dupStr(item->valuestring);
    if (item->string != nullptr) {
        dup->string = dupStr(item->string);
        dup->type &= ~cJSON_StringIsConst;
    }
    if (!recurse) return dup;
    cJSON* prev = nullptr;
    for (const cJSON* c = item->child; c != nullptr; c = c->next) {
        cJSON* childDup = cJSON_Duplicate(c, 1);
        if (childDup == nullptr) {
            cJSON_Delete(dup);
            return nullptr;
        }
        if (prev == nullptr) dup->child = childDup;
        else {
            prev->next = childDup;
            childDup->prev = prev;
        }
        prev = childDup;
    }
    return dup;
}

void cJSON_Minify(char* json) {
    if (json == nullptr) return;
    char* into = json;
    while (*json != '\0') {
        if (*json == ' ' || *json == '\t' || *json == '\r' || *json == '\n') {
            ++json;
        } else if (json[0] == '/' && json[1] == '/') {
            while (*json != '\0' && *json != '\n') ++json;
        } else if (json[0] == '/' && json[1] == '*') {
            json += 2;
            while (*json != '\0' && !(json[0] == '*' && json[1] == '/')) ++json;
            if (*json != '\0') json += 2;
        } else if (*json == '\"') {
            *into++ = *json++;
            while (*json != '\0' && *json != '\"') {
                if (*json == '\\' && json[1] != '\0') *into++ = *json++;
                *into++ = *json++;
            }
            if (*json == '\"') *into++ = *json++;
        } else {
            *into++ = *json++;
        }
    }
    *into = '\0';
}

double cJSON_SetNumberHelper(cJSON* object, double number) {
    if (object == nullptr) return number;
    if (number >= static_cast<double>(std::numeric_limits<int>::max())) {
        object->valueint = std::numeric_limits<int>::max();
    } else if (number <= static_cast<double>(std::numeric_limits<int>::min())) {
        object->valueint = std::numeric_limits<int>::min();
    } else {
        object->valueint = static_cast<int>(number);
    }
    object->valuedouble = number;
    return number;
}

}  // extern "C"

// ---------------------------------------------------------------------------
// BMP I/O Clean-Room Implementation
// ---------------------------------------------------------------------------

namespace {

constexpr size_t kMaxBmpBytes = 256u * 1024u * 1024u;

inline bool validateBmpHeader(const BmpFileHeader& fh,
                              const BmpInfoHeader& ih,
                              uint16_t expectedBpp,
                              int& outW,
                              int& outH,
                              bool& outTopDown) noexcept {
    if (fh.bfType != kBmpMagic) return false;
    if (ih.biSize < sizeof(BmpInfoHeader)) return false;
    if (ih.biWidth <= 0 || ih.biHeight == 0 ||
        ih.biHeight == std::numeric_limits<int32_t>::min()) {
        return false;
    }
    if (ih.biPlanes != 1 || ih.biCompression != 0) return false;
    if (expectedBpp != 0 && ih.biBitCount != expectedBpp) return false;
    const uint64_t minOff = static_cast<uint64_t>(sizeof(BmpFileHeader)) + ih.biSize;
    if (fh.bfOffBits < minOff) return false;
    outW = ih.biWidth;
    outTopDown = (ih.biHeight < 0);
    outH = outTopDown ? -ih.biHeight : ih.biHeight;
    return true;
}

inline bool checkedMulSize(size_t a, size_t b, size_t maxBytes, size_t& out) noexcept {
    if (a == 0 || b == 0) {
        out = 0;
        return false;
    }
    if (a > maxBytes / b) return false;
    out = a * b;
    return true;
}

}  // namespace

int BmpGetInfo(const char* filename, int* width, int* height) {
    if (filename == nullptr || width == nullptr || height == nullptr) return -1;
    FILE* fp = std::fopen(filename, "rb");
    if (fp == nullptr) return -1;
    BmpFileHeader fh{};
    BmpInfoHeader ih{};
    int w = 0, h = 0;
    bool topDown = false;
    bool ok = (std::fread(&fh, sizeof(fh), 1, fp) == 1) &&
              (std::fread(&ih, sizeof(ih), 1, fp) == 1) &&
              validateBmpHeader(fh, ih, 0, w, h, topDown);
    std::fclose(fp);
    if (!ok) return -1;
    *width = w;
    *height = h;
    return 0;
}

unsigned char* LoadBmp(const char* filename, int* width, int* height) {
    if (filename == nullptr || width == nullptr || height == nullptr) return nullptr;
    FILE* fp = std::fopen(filename, "rb");
    if (fp == nullptr) return nullptr;
    BmpFileHeader fh{};
    BmpInfoHeader ih{};
    int w = 0, h = 0;
    bool topDown = false;
    if (std::fread(&fh, sizeof(fh), 1, fp) != 1 ||
        std::fread(&ih, sizeof(ih), 1, fp) != 1 ||
        !validateBmpHeader(fh, ih, 24, w, h, topDown)) {
        std::fclose(fp);
        return nullptr;
    }
    size_t rowBytes = 0;
    size_t totalBytes = 0;
    if (!checkedMulSize(static_cast<size_t>(w), 3u, kMaxBmpBytes, rowBytes) ||
        !checkedMulSize(rowBytes, static_cast<size_t>(h), kMaxBmpBytes, totalBytes)) {
        std::fclose(fp);
        return nullptr;
    }
    size_t rowStride = (rowBytes + 3u) & ~size_t{3u};

    auto* out = static_cast<unsigned char*>(std::malloc(totalBytes));
    auto* rowBuf = static_cast<unsigned char*>(std::malloc(rowStride));
    if (out == nullptr || rowBuf == nullptr) {
        std::free(rowBuf);
        std::free(out);
        std::fclose(fp);
        return nullptr;
    }
    if (std::fseek(fp, static_cast<long>(fh.bfOffBits), SEEK_SET) != 0) {
        std::free(rowBuf);
        std::free(out);
        std::fclose(fp);
        return nullptr;
    }
    for (int y = 0; y < h; ++y) {
        if (std::fread(rowBuf, 1, rowStride, fp) != rowStride) {
            std::free(rowBuf);
            std::free(out);
            std::fclose(fp);
            return nullptr;
        }
        int dstY = topDown ? y : (h - 1 - y);
        std::memcpy(out + static_cast<size_t>(dstY) * rowBytes, rowBuf, rowBytes);
    }
    std::free(rowBuf);
    std::fclose(fp);
    *width = w;
    *height = h;
    return out;
}

unsigned char* LoadBmp8Bit(const char* filename, int* width, int* height) {
    if (filename == nullptr || width == nullptr || height == nullptr) return nullptr;
    FILE* fp = std::fopen(filename, "rb");
    if (fp == nullptr) return nullptr;
    BmpFileHeader fh{};
    BmpInfoHeader ih{};
    int w = 0, h = 0;
    bool topDown = false;
    if (std::fread(&fh, sizeof(fh), 1, fp) != 1 ||
        std::fread(&ih, sizeof(ih), 1, fp) != 1 ||
        !validateBmpHeader(fh, ih, 8, w, h, topDown)) {
        std::fclose(fp);
        return nullptr;
    }
    size_t rowBytes = static_cast<size_t>(w);
    size_t totalBytes = 0;
    if (!checkedMulSize(rowBytes, static_cast<size_t>(h), kMaxBmpBytes, totalBytes)) {
        std::fclose(fp);
        return nullptr;
    }
    size_t rowStride = (rowBytes + 3u) & ~size_t{3u};

    auto* out = static_cast<unsigned char*>(std::malloc(totalBytes));
    auto* rowBuf = static_cast<unsigned char*>(std::malloc(rowStride));
    if (out == nullptr || rowBuf == nullptr) {
        std::free(rowBuf);
        std::free(out);
        std::fclose(fp);
        return nullptr;
    }
    if (std::fseek(fp, static_cast<long>(fh.bfOffBits), SEEK_SET) != 0) {
        std::free(rowBuf);
        std::free(out);
        std::fclose(fp);
        return nullptr;
    }
    for (int y = 0; y < h; ++y) {
        if (std::fread(rowBuf, 1, rowStride, fp) != rowStride) {
            std::free(rowBuf);
            std::free(out);
            std::fclose(fp);
            return nullptr;
        }
        int dstY = topDown ? y : (h - 1 - y);
        std::memcpy(out + static_cast<size_t>(dstY) * rowBytes, rowBuf, rowBytes);
    }
    std::free(rowBuf);
    std::fclose(fp);
    *width = w;
    *height = h;
    return out;
}

int loadbmp4bit(const char* filename, int* width, int* height, unsigned char* outBuf) {
    if (filename == nullptr || width == nullptr || height == nullptr || outBuf == nullptr) return -1;
    FILE* fp = std::fopen(filename, "rb");
    if (fp == nullptr) return -1;
    BmpFileHeader fh{};
    BmpInfoHeader ih{};
    int w = 0, h = 0;
    bool topDown = false;
    if (std::fread(&fh, sizeof(fh), 1, fp) != 1 ||
        std::fread(&ih, sizeof(ih), 1, fp) != 1 ||
        !validateBmpHeader(fh, ih, 4, w, h, topDown)) {
        std::fclose(fp);
        return -1;
    }
    size_t totalPixels = 0;
    if (!checkedMulSize(static_cast<size_t>(w), static_cast<size_t>(h), kMaxBmpBytes, totalPixels)) {
        std::fclose(fp);
        return -1;
    }
    size_t packedRow = (static_cast<size_t>(w) + 1u) / 2u;
    size_t rowStride = (packedRow + 3u) & ~size_t{3u};

    if (std::fseek(fp, static_cast<long>(fh.bfOffBits), SEEK_SET) != 0) {
        std::fclose(fp);
        return -1;
    }
    auto* rowBuf = static_cast<unsigned char*>(std::malloc(rowStride));
    if (rowBuf == nullptr) {
        std::fclose(fp);
        return -1;
    }
    for (int y = 0; y < h; ++y) {
        if (std::fread(rowBuf, 1, rowStride, fp) != rowStride) {
            std::free(rowBuf);
            std::fclose(fp);
            return -1;
        }
        int dstY = topDown ? y : (h - 1 - y);
        unsigned char* dstRow = outBuf + static_cast<size_t>(dstY) * static_cast<size_t>(w);
        for (int x = 0; x < w; ++x) {
            unsigned char byte = rowBuf[static_cast<size_t>(x >> 1)];
            dstRow[x] = (x & 1) == 0 ? static_cast<unsigned char>((byte >> 4) & 0x0F)
                                     : static_cast<unsigned char>(byte & 0x0F);
        }
    }
    std::free(rowBuf);
    std::fclose(fp);
    *width = w;
    *height = h;
    return 0;
}

int SaveBmp(const char* filename, unsigned char* data, int width, int height) {
    if (filename == nullptr || data == nullptr || width <= 0 || height <= 0) return -1;
    size_t rowBytes = 0;
    size_t imgSize64 = 0;
    if (!checkedMulSize(static_cast<size_t>(width), 3u, kMaxBmpBytes, rowBytes)) return -1;
    size_t rowStride = (rowBytes + 3u) & ~size_t{3u};
    constexpr uint32_t kOffBits = sizeof(BmpFileHeader) + sizeof(BmpInfoHeader);
    if (!checkedMulSize(rowStride, static_cast<size_t>(height),
                        std::numeric_limits<uint32_t>::max() - kOffBits, imgSize64)) {
        return -1;
    }
    uint32_t imgSize = static_cast<uint32_t>(imgSize64);
    auto* rowBuf = static_cast<unsigned char*>(std::calloc(1, rowStride));
    if (rowBuf == nullptr) return -1;
    FILE* fp = std::fopen(filename, "wb");
    if (fp == nullptr) {
        std::free(rowBuf);
        return -1;
    }

    BmpFileHeader fh{};
    fh.bfType = kBmpMagic;
    fh.bfOffBits = kOffBits;
    fh.bfSize = fh.bfOffBits + imgSize;

    BmpInfoHeader ih{};
    ih.biSize = sizeof(BmpInfoHeader);
    ih.biWidth = width;
    ih.biHeight = height;
    ih.biPlanes = 1;
    ih.biBitCount = 24;
    ih.biSizeImage = imgSize;

    bool ok = (std::fwrite(&fh, sizeof(fh), 1, fp) == 1) &&
              (std::fwrite(&ih, sizeof(ih), 1, fp) == 1);
    for (int y = height - 1; ok && y >= 0; --y) {
        std::memcpy(rowBuf, data + static_cast<size_t>(y) * rowBytes, rowBytes);
        ok = (std::fwrite(rowBuf, 1, rowStride, fp) == rowStride);
    }
    std::free(rowBuf);
    if (std::fclose(fp) != 0) ok = false;
    return ok ? 0 : -1;
}

int SaveBmp8Bit(const char* filename, unsigned char* data, int width, int height, unsigned char* palette) {
    if (filename == nullptr || data == nullptr || width <= 0 || height <= 0) return -1;
    size_t rowBytes = static_cast<size_t>(width);
    size_t rowStride = (rowBytes + 3u) & ~size_t{3u};
    constexpr uint32_t kPalBytes = 256u * 4u;
    constexpr uint32_t kOffBits = sizeof(BmpFileHeader) + sizeof(BmpInfoHeader) + kPalBytes;
    size_t imgSize64 = 0;
    if (!checkedMulSize(rowStride, static_cast<size_t>(height),
                        std::numeric_limits<uint32_t>::max() - kOffBits, imgSize64)) {
        return -1;
    }
    uint32_t imgSize = static_cast<uint32_t>(imgSize64);
    auto* rowBuf = static_cast<unsigned char*>(std::calloc(1, rowStride));
    if (rowBuf == nullptr) return -1;
    FILE* fp = std::fopen(filename, "wb");
    if (fp == nullptr) {
        std::free(rowBuf);
        return -1;
    }

    BmpFileHeader fh{};
    fh.bfType = kBmpMagic;
    fh.bfOffBits = kOffBits;
    fh.bfSize = fh.bfOffBits + imgSize;

    BmpInfoHeader ih{};
    ih.biSize = sizeof(BmpInfoHeader);
    ih.biWidth = width;
    ih.biHeight = height;
    ih.biPlanes = 1;
    ih.biBitCount = 8;
    ih.biSizeImage = imgSize;
    ih.biClrUsed = 256;

    unsigned char defaultPal[kPalBytes];
    const unsigned char* palPtr = palette;
    if (palPtr == nullptr) {
        for (int i = 0; i < 256; ++i) {
            defaultPal[i * 4 + 0] = static_cast<unsigned char>(i);
            defaultPal[i * 4 + 1] = static_cast<unsigned char>(i);
            defaultPal[i * 4 + 2] = static_cast<unsigned char>(i);
            defaultPal[i * 4 + 3] = 0;
        }
        palPtr = defaultPal;
    }

    bool ok = (std::fwrite(&fh, sizeof(fh), 1, fp) == 1) &&
              (std::fwrite(&ih, sizeof(ih), 1, fp) == 1) &&
              (std::fwrite(palPtr, 1, kPalBytes, fp) == kPalBytes);
    for (int y = height - 1; ok && y >= 0; --y) {
        std::memcpy(rowBuf, data + static_cast<size_t>(y) * rowBytes, rowBytes);
        ok = (std::fwrite(rowBuf, 1, rowStride, fp) == rowStride);
    }
    std::free(rowBuf);
    if (std::fclose(fp) != 0) ok = false;
    return ok ? 0 : -1;
}

int SaveBmp8BitDefPal(const char* filename, unsigned char* data, int width, int height) {
    return SaveBmp8Bit(filename, data, width, height, nullptr);
}

int SaveBmp4Bit(const char* filename, unsigned char* data, int width, int height, unsigned char* palette) {
    if (filename == nullptr || data == nullptr || width <= 0 || height <= 0) return -1;
    size_t packedRow = (static_cast<size_t>(width) + 1u) / 2u;
    size_t rowStride = (packedRow + 3u) & ~size_t{3u};
    constexpr uint32_t kPalBytes = 16u * 4u;
    constexpr uint32_t kOffBits = sizeof(BmpFileHeader) + sizeof(BmpInfoHeader) + kPalBytes;
    size_t imgSize64 = 0;
    if (!checkedMulSize(rowStride, static_cast<size_t>(height),
                        std::numeric_limits<uint32_t>::max() - kOffBits, imgSize64)) {
        return -1;
    }
    uint32_t imgSize = static_cast<uint32_t>(imgSize64);
    auto* rowBuf = static_cast<unsigned char*>(std::calloc(1, rowStride));
    if (rowBuf == nullptr) return -1;
    FILE* fp = std::fopen(filename, "wb");
    if (fp == nullptr) {
        std::free(rowBuf);
        return -1;
    }

    BmpFileHeader fh{};
    fh.bfType = kBmpMagic;
    fh.bfOffBits = kOffBits;
    fh.bfSize = fh.bfOffBits + imgSize;

    BmpInfoHeader ih{};
    ih.biSize = sizeof(BmpInfoHeader);
    ih.biWidth = width;
    ih.biHeight = height;
    ih.biPlanes = 1;
    ih.biBitCount = 4;
    ih.biSizeImage = imgSize;
    ih.biClrUsed = 16;

    unsigned char defaultPal[kPalBytes];
    const unsigned char* palPtr = palette;
    if (palPtr == nullptr) {
        for (int i = 0; i < 16; ++i) {
            unsigned char v = static_cast<unsigned char>(i * 17);
            defaultPal[i * 4 + 0] = v;
            defaultPal[i * 4 + 1] = v;
            defaultPal[i * 4 + 2] = v;
            defaultPal[i * 4 + 3] = 0;
        }
        palPtr = defaultPal;
    }

    bool ok = (std::fwrite(&fh, sizeof(fh), 1, fp) == 1) &&
              (std::fwrite(&ih, sizeof(ih), 1, fp) == 1) &&
              (std::fwrite(palPtr, 1, kPalBytes, fp) == kPalBytes);
    for (int y = height - 1; ok && y >= 0; --y) {
        std::memset(rowBuf, 0, rowStride);
        const unsigned char* srcRow = data + static_cast<size_t>(y) * static_cast<size_t>(width);
        for (int x = 0; x < width; ++x) {
            unsigned char nib = srcRow[x] & 0x0F;
            if ((x & 1) == 0) rowBuf[static_cast<size_t>(x >> 1)] |= static_cast<unsigned char>(nib << 4);
            else rowBuf[static_cast<size_t>(x >> 1)] |= nib;
        }
        ok = (std::fwrite(rowBuf, 1, rowStride, fp) == rowStride);
    }
    std::free(rowBuf);
    if (std::fclose(fp) != 0) ok = false;
    return ok ? 0 : -1;
}

int SaveBmp2Bit(const char* filename, unsigned char* data, int width, int height, unsigned char* palette) {
    if (filename == nullptr || data == nullptr || width <= 0 || height <= 0) return -1;
    size_t packedRow = (static_cast<size_t>(width) + 7u) / 8u;
    size_t rowStride = (packedRow + 3u) & ~size_t{3u};
    constexpr uint32_t kPalBytes = 2u * 4u;
    constexpr uint32_t kOffBits = sizeof(BmpFileHeader) + sizeof(BmpInfoHeader) + kPalBytes;
    size_t imgSize64 = 0;
    if (!checkedMulSize(rowStride, static_cast<size_t>(height),
                        std::numeric_limits<uint32_t>::max() - kOffBits, imgSize64)) {
        return -1;
    }
    uint32_t imgSize = static_cast<uint32_t>(imgSize64);
    auto* rowBuf = static_cast<unsigned char*>(std::calloc(1, rowStride));
    if (rowBuf == nullptr) return -1;
    FILE* fp = std::fopen(filename, "wb");
    if (fp == nullptr) {
        std::free(rowBuf);
        return -1;
    }

    BmpFileHeader fh{};
    fh.bfType = kBmpMagic;
    fh.bfOffBits = kOffBits;
    fh.bfSize = fh.bfOffBits + imgSize;

    BmpInfoHeader ih{};
    ih.biSize = sizeof(BmpInfoHeader);
    ih.biWidth = width;
    ih.biHeight = height;
    ih.biPlanes = 1;
    ih.biBitCount = 1;
    ih.biSizeImage = imgSize;
    ih.biClrUsed = 2;

    unsigned char defaultPal[kPalBytes] = {0, 0, 0, 0, 255, 255, 255, 0};
    const unsigned char* palPtr = (palette != nullptr) ? palette : defaultPal;

    bool ok = (std::fwrite(&fh, sizeof(fh), 1, fp) == 1) &&
              (std::fwrite(&ih, sizeof(ih), 1, fp) == 1) &&
              (std::fwrite(palPtr, 1, kPalBytes, fp) == kPalBytes);
    for (int y = height - 1; ok && y >= 0; --y) {
        std::memset(rowBuf, 0, rowStride);
        const unsigned char* srcRow = data + static_cast<size_t>(y) * static_cast<size_t>(width);
        for (int x = 0; x < width; ++x) {
            if (srcRow[x] != 0) {
                rowBuf[static_cast<size_t>(x >> 3)] |= static_cast<unsigned char>(0x80u >> (x & 7));
            }
        }
        ok = (std::fwrite(rowBuf, 1, rowStride, fp) == rowStride);
    }
    std::free(rowBuf);
    if (std::fclose(fp) != 0) ok = false;
    return ok ? 0 : -1;
}
