#version 450
precision mediump float;

// Yasvara Kaca High-Res Optical Liquid Glass Filter (Adreno 825 FP16 optimized).
// 9-tap isotropic Golden-Angle Gaussian disk operating at 0.5x native (640x1386 on onyx):
// eliminates square/diamond Kawase ringing & sharp home-widget text edges while preserving
// rich, luminous, high-resolution color clouds inside every iOS 27 Liquid Glass surface!

layout(set = 0, binding = 0) uniform sampler2D uSrc;
layout(location = 0) out mediump vec4 outColor;

layout(push_constant) uniform Push {
    highp vec2 uv_scale;
    highp vec2 uv_bias;
    highp vec2 clamp_min;
    highp vec2 clamp_max;
    highp vec2 step_scale;
    highp vec2 inv_src_size;
    highp float cross_fade;
    highp float weighted_fade;
    highp vec2 _pad;
} pc;

mediump vec3 sampleClamped(highp vec2 xy) {
    return texture(uSrc, clamp(xy, pc.clamp_min, pc.clamp_max) * pc.inv_src_size).rgb;
}

void main() {
    highp vec2 src = gl_FragCoord.xy * pc.uv_scale + pc.uv_bias;
    highp vec2 r1 = pc.step_scale;
    highp vec2 r2 = pc.step_scale * 1.92;

    // Center + inner diamond (45-deg rotated) + outer ring (22.5-deg staggered) = isotropic disk
    mediump vec3 c = sampleClamped(src) * 0.20;
    c += sampleClamped(src + vec2( r1.x * 0.7071,  r1.y * 0.7071)) * 0.115;
    c += sampleClamped(src + vec2(-r1.x * 0.7071,  r1.y * 0.7071)) * 0.115;
    c += sampleClamped(src + vec2( r1.x * 0.7071, -r1.y * 0.7071)) * 0.115;
    c += sampleClamped(src + vec2(-r1.x * 0.7071, -r1.y * 0.7071)) * 0.115;

    c += sampleClamped(src + vec2( r2.x * 0.9239,  r2.y * 0.3827)) * 0.085;
    c += sampleClamped(src + vec2(-r2.x * 0.3827,  r2.y * 0.9239)) * 0.085;
    c += sampleClamped(src + vec2(-r2.x * 0.9239, -r2.y * 0.3827)) * 0.085;
    c += sampleClamped(src + vec2( r2.x * 0.3827, -r2.y * 0.9239)) * 0.085;

    outColor = vec4(c, 1.0);
}
