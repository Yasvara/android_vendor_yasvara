// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

// Rust-backed `histogram::Ringbuffer` (`libhistogram.so`).
// Eliminates 512x per-frame ALOGI & std::cout spam from stock CAF ringbuffer.cpp.

#include <cutils/compiler.h>
#include <log/log.h>
#include <unistd.h>

#include <algorithm>

#include "ringbuffer.h"
#include "yasvara_display_rs.h"

static_assert(HIST_V_SIZE == 256, "HIST_V_SIZE expected to be 256");

nsecs_t histogram::DefaultTimeKeeper::current_time() const {
  return systemTime(SYSTEM_TIME_MONOTONIC);
}

histogram::Ringbuffer::Ringbuffer(size_t ringbuffer_size, std::unique_ptr<histogram::TimeKeeper> tk)
    : rb_max_size(ringbuffer_size), timekeeper(std::move(tk)), cumulative_frame_count(0) {
  cumulative_bins.fill(0);
}

std::unique_ptr<histogram::Ringbuffer> histogram::Ringbuffer::create(
    size_t ringbuffer_size, std::unique_ptr<histogram::TimeKeeper> tk) {
  if ((ringbuffer_size == 0) || !tk) return nullptr;
  return std::unique_ptr<histogram::Ringbuffer>(
      new histogram::Ringbuffer(ringbuffer_size, std::move(tk)));
}

void histogram::Ringbuffer::update_cumulative(nsecs_t now, uint64_t &count,
                                              std::array<uint64_t, HIST_V_SIZE> &bins) const {
  if (ringbuffer.empty()) return;

  count++;
  const auto delta = std::chrono::duration_cast<std::chrono::milliseconds>(
      std::chrono::nanoseconds(now - ringbuffer.front().start_timestamp));
  if (delta.count() > 0) {
    yas_hist_accum_saturating(bins.data(), ringbuffer.front().histogram.data,
                              static_cast<uint64_t>(delta.count()));
  }
}

void histogram::Ringbuffer::insert(drm_msm_hist const &frame) {
  std::unique_lock<decltype(mutex)> lk(mutex);
  auto now = timekeeper->current_time();
  update_cumulative(now, cumulative_frame_count, cumulative_bins);

  if (ringbuffer.size() == rb_max_size) ringbuffer.pop_back();
  if (!ringbuffer.empty()) ringbuffer.front().end_timestamp = now;
  ringbuffer.push_front({frame, now, 0});
}

bool histogram::Ringbuffer::resize(size_t ringbuffer_size) {
  std::unique_lock<decltype(mutex)> lk(mutex);
  if (ringbuffer_size == 0) return false;
  rb_max_size = ringbuffer_size;
  if (ringbuffer.size() > rb_max_size) ringbuffer.resize(rb_max_size);
  return true;
}

histogram::Ringbuffer::Sample histogram::Ringbuffer::collect_cumulative() const {
  std::unique_lock<decltype(mutex)> lk(mutex);
  histogram::Ringbuffer::Sample sample{cumulative_frame_count, cumulative_bins};
  update_cumulative(timekeeper->current_time(), std::get<0>(sample), std::get<1>(sample));
  return sample;
}

histogram::Ringbuffer::Sample histogram::Ringbuffer::collect_ringbuffer_all() const {
  std::unique_lock<decltype(mutex)> lk(mutex);
  return collect_max(ringbuffer.size(), lk);
}

histogram::Ringbuffer::Sample histogram::Ringbuffer::collect_after(nsecs_t timestamp) const {
  std::unique_lock<decltype(mutex)> lk(mutex);
  return collect_max_after(timestamp, ringbuffer.size(), lk);
}

histogram::Ringbuffer::Sample histogram::Ringbuffer::collect_max(uint32_t max_frames) const {
  std::unique_lock<decltype(mutex)> lk(mutex);
  return collect_max(max_frames, lk);
}

histogram::Ringbuffer::Sample histogram::Ringbuffer::collect_max_after(nsecs_t timestamp,
                                                                       uint32_t max_frames) const {
  std::unique_lock<decltype(mutex)> lk(mutex);
  return collect_max_after(timestamp, max_frames, lk);
}

histogram::Ringbuffer::Sample histogram::Ringbuffer::collect_max(
    uint32_t max_frames, std::unique_lock<std::mutex> const &) const {
  auto collect_first = std::min(static_cast<size_t>(max_frames), ringbuffer.size());
  if (collect_first == 0) return {0, {}};
  std::array<uint64_t, HIST_V_SIZE> bins;
  bins.fill(0);
  for (auto it = ringbuffer.begin();
       it != ringbuffer.end() && it != ringbuffer.begin() + collect_first; ++it) {
    nsecs_t end_timestamp = (it == ringbuffer.begin()) ? timekeeper->current_time() : it->end_timestamp;
    const auto delta = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::nanoseconds(end_timestamp - it->start_timestamp));
    if (delta.count() > 0) {
      yas_hist_accum_wrapping(bins.data(), it->histogram.data, static_cast<uint64_t>(delta.count()));
    }
  }
  return {collect_first, bins};
}

histogram::Ringbuffer::Sample histogram::Ringbuffer::collect_max_after(
    nsecs_t timestamp, uint32_t max_frames, std::unique_lock<std::mutex> const &lk) const {
  auto ts_filter_begin = std::lower_bound(
      ringbuffer.begin(), ringbuffer.end(), HistogramEntry{{}, timestamp, 0},
      [](auto const &a, auto const &b) { return a.start_timestamp >= b.start_timestamp; });

  auto collect_last = std::min(std::distance(ringbuffer.begin(), ts_filter_begin),
                               static_cast<std::ptrdiff_t>(max_frames));
  return collect_max(collect_last, lk);
}
