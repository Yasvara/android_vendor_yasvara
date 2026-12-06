#include <yasvara_compositor_ffi.h>
#include <cstdio>
#include <type_traits>

static_assert(std::is_standard_layout_v<YasBackdropLayerDigest>);
static_assert(std::is_standard_layout_v<YasBackdropQuery>);
static_assert(std::is_standard_layout_v<YasBackdropCacheState>);
static_assert(std::is_standard_layout_v<YasBlurCacheDecision>);
static_assert(std::is_standard_layout_v<YasLayerDirtyGate>);
static_assert(std::is_standard_layout_v<YasTopologyLayerPod>);
static_assert(std::is_standard_layout_v<YasFastFlipState>);
static_assert(std::is_standard_layout_v<YasPaceState>);

int main() {
    size_t rust_sizes[8] = {};
    yasvara_compositor_abi_sizes(rust_sizes);
    const size_t cpp_sizes[8] = {
            sizeof(YasBackdropLayerDigest), sizeof(YasBackdropQuery),
            sizeof(YasBackdropCacheState),  sizeof(YasBlurCacheDecision),
            sizeof(YasLayerDirtyGate),      sizeof(YasTopologyLayerPod),
            sizeof(YasFastFlipState),       sizeof(YasPaceState),
    };
    for (int i = 0; i < 8; ++i) {
        if (rust_sizes[i] != cpp_sizes[i]) {
            std::fprintf(stderr, "ABI mismatch at slot %d: rust=%zu cpp=%zu\n", i, rust_sizes[i],
                         cpp_sizes[i]);
            return 1;
        }
    }
    std::printf("ABI check OK (8 POD structs exact parity)\n");
    return 0;
}
