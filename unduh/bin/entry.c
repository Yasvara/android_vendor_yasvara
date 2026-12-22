// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#include <stdint.h>

extern int32_t unduh_entry(int32_t argc, const char *const *argv);

int main(int argc, char **argv) {
    return unduh_entry((int32_t)argc, (const char *const *)argv);
}
