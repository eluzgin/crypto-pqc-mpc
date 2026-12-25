// Minimal data-parallel helper for the heavy local loops of the OT layer.
#pragma once

#include <cstddef>
#include <functional>

namespace pqc_mpc {

// Worker threads used by parallel_for. Defaults to the hardware concurrency,
// capped at 16; set_threads(1) makes everything single-threaded. Results never
// depend on the thread count.
unsigned threads();
void set_threads(unsigned count);

// Splits [0, count) into contiguous ranges and runs fn(begin, end, worker) on
// each, worker < threads(). Blocks until all are done; rethrows the first
// exception thrown by a worker.
void parallel_for(size_t count, const std::function<void(size_t, size_t, unsigned)>& fn);

}  // namespace pqc_mpc
