// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstddef>
#include <cstdint>

#define MIALGO_UTILS_EXPORT __attribute__((visibility("default")))

#ifdef __cplusplus
extern "C" {
#endif

// Exact cJSON v1.3.2 bitflag type constants (verified against stock libmialgo_utils.so)
#define cJSON_Invalid       (0)
#define cJSON_False         (1 << 0)
#define cJSON_True          (1 << 1)
#define cJSON_NULL          (1 << 2)
#define cJSON_Number        (1 << 3)
#define cJSON_String        (1 << 4)
#define cJSON_Array         (1 << 5)
#define cJSON_Object        (1 << 6)
#define cJSON_Raw           (1 << 7)

#define cJSON_IsReference   256
#define cJSON_StringIsConst 512

typedef struct cJSON {
    struct cJSON* next;
    struct cJSON* prev;
    struct cJSON* child;
    int type;
    char* valuestring;
    int valueint;
    double valuedouble;
    char* string;
} cJSON;

typedef struct cJSON_Hooks {
    void* (*malloc_fn)(size_t sz);
    void (*free_fn)(void* ptr);
} cJSON_Hooks;

#ifdef __cplusplus
static_assert(sizeof(cJSON) == 0x40, "cJSON ABI size mismatch");
static_assert(offsetof(cJSON, type) == 0x18, "cJSON::type offset mismatch");
static_assert(offsetof(cJSON, valuestring) == 0x20, "cJSON::valuestring offset mismatch");
static_assert(offsetof(cJSON, valueint) == 0x28, "cJSON::valueint offset mismatch");
static_assert(offsetof(cJSON, valuedouble) == 0x30, "cJSON::valuedouble offset mismatch");
static_assert(offsetof(cJSON, string) == 0x38, "cJSON::string offset mismatch");
#endif

MIALGO_UTILS_EXPORT const char* cJSON_Version(void);
MIALGO_UTILS_EXPORT void cJSON_InitHooks(cJSON_Hooks* hooks);
MIALGO_UTILS_EXPORT cJSON* cJSON_Parse(const char* value);
MIALGO_UTILS_EXPORT cJSON* cJSON_ParseWithOpts(const char* value,
                                               const char** return_parse_end,
                                               int require_null_terminated);
MIALGO_UTILS_EXPORT char* cJSON_Print(const cJSON* item);
MIALGO_UTILS_EXPORT char* cJSON_PrintUnformatted(const cJSON* item);
MIALGO_UTILS_EXPORT char* cJSON_PrintBuffered(const cJSON* item, int prebuffer, int fmt);
MIALGO_UTILS_EXPORT int cJSON_PrintPreallocated(cJSON* item, char* buf, const int len, const int fmt);
MIALGO_UTILS_EXPORT void cJSON_Delete(cJSON* c);
MIALGO_UTILS_EXPORT int cJSON_GetArraySize(const cJSON* array);
MIALGO_UTILS_EXPORT cJSON* cJSON_GetArrayItem(const cJSON* array, int item);
MIALGO_UTILS_EXPORT cJSON* cJSON_GetObjectItem(const cJSON* object, const char* string);
MIALGO_UTILS_EXPORT int cJSON_HasObjectItem(const cJSON* object, const char* string);
MIALGO_UTILS_EXPORT const char* cJSON_GetErrorPtr(void);

MIALGO_UTILS_EXPORT cJSON* cJSON_CreateNull(void);
MIALGO_UTILS_EXPORT cJSON* cJSON_CreateTrue(void);
MIALGO_UTILS_EXPORT cJSON* cJSON_CreateFalse(void);
MIALGO_UTILS_EXPORT cJSON* cJSON_CreateBool(int b);
MIALGO_UTILS_EXPORT cJSON* cJSON_CreateNumber(double num);
MIALGO_UTILS_EXPORT cJSON* cJSON_CreateString(const char* string);
MIALGO_UTILS_EXPORT cJSON* cJSON_CreateRaw(const char* raw);
MIALGO_UTILS_EXPORT cJSON* cJSON_CreateArray(void);
MIALGO_UTILS_EXPORT cJSON* cJSON_CreateObject(void);

MIALGO_UTILS_EXPORT cJSON* cJSON_CreateIntArray(const int* numbers, int count);
MIALGO_UTILS_EXPORT cJSON* cJSON_CreateFloatArray(const float* numbers, int count);
MIALGO_UTILS_EXPORT cJSON* cJSON_CreateDoubleArray(const double* numbers, int count);
MIALGO_UTILS_EXPORT cJSON* cJSON_CreateStringArray(const char** strings, int count);

MIALGO_UTILS_EXPORT void cJSON_AddItemToArray(cJSON* array, cJSON* item);
MIALGO_UTILS_EXPORT void cJSON_AddItemToObject(cJSON* object, const char* string, cJSON* item);
MIALGO_UTILS_EXPORT void cJSON_AddItemToObjectCS(cJSON* object, const char* string, cJSON* item);
MIALGO_UTILS_EXPORT void cJSON_AddItemReferenceToArray(cJSON* array, cJSON* item);
MIALGO_UTILS_EXPORT void cJSON_AddItemReferenceToObject(cJSON* object, const char* string, cJSON* item);

MIALGO_UTILS_EXPORT cJSON* cJSON_DetachItemFromArray(cJSON* array, int which);
MIALGO_UTILS_EXPORT void cJSON_DeleteItemFromArray(cJSON* array, int which);
MIALGO_UTILS_EXPORT cJSON* cJSON_DetachItemFromObject(cJSON* object, const char* string);
MIALGO_UTILS_EXPORT void cJSON_DeleteItemFromObject(cJSON* object, const char* string);

MIALGO_UTILS_EXPORT void cJSON_InsertItemInArray(cJSON* array, int which, cJSON* newitem);
MIALGO_UTILS_EXPORT void cJSON_ReplaceItemInArray(cJSON* array, int which, cJSON* newitem);
MIALGO_UTILS_EXPORT void cJSON_ReplaceItemInObject(cJSON* object, const char* string, cJSON* newitem);

MIALGO_UTILS_EXPORT cJSON* cJSON_Duplicate(const cJSON* item, int recurse);
MIALGO_UTILS_EXPORT void cJSON_Minify(char* json);
MIALGO_UTILS_EXPORT double cJSON_SetNumberHelper(cJSON* object, double number);

#ifdef __cplusplus
}  // extern "C"

// C++ BMP I/O exports (exact mangled signatures matching stock libmialgo_utils.so)
MIALGO_UTILS_EXPORT int BmpGetInfo(const char* filename, int* width, int* height);
MIALGO_UTILS_EXPORT unsigned char* LoadBmp(const char* filename, int* width, int* height);
MIALGO_UTILS_EXPORT unsigned char* LoadBmp8Bit(const char* filename, int* width, int* height);
MIALGO_UTILS_EXPORT int loadbmp4bit(const char* filename, int* width, int* height, unsigned char* outBuf);
MIALGO_UTILS_EXPORT int SaveBmp(const char* filename, unsigned char* data, int width, int height);
MIALGO_UTILS_EXPORT int SaveBmp8Bit(const char* filename, unsigned char* data, int width, int height, unsigned char* palette);
MIALGO_UTILS_EXPORT int SaveBmp8BitDefPal(const char* filename, unsigned char* data, int width, int height);
MIALGO_UTILS_EXPORT int SaveBmp4Bit(const char* filename, unsigned char* data, int width, int height, unsigned char* palette);
MIALGO_UTILS_EXPORT int SaveBmp2Bit(const char* filename, unsigned char* data, int width, int height, unsigned char* palette);
#endif
