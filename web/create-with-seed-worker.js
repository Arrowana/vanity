import init, { bench_create_with_seed_cpu_worker } from "../pkg/vanity.js";

const ready = init();
let activeRunId = null;

self.onmessage = async (event) => {
  const {
    type = "run",
    runId = 0,
    base,
    owner,
    prefix,
    startNonce,
    workerIndex,
    workerCount,
    durationMs,
    forever = false,
  } = event.data;

  if (type === "stop") {
    if (runId === activeRunId) {
      activeRunId = null;
    }
    return;
  }

  activeRunId = runId;

  try {
    await ready;
    let nextStartNonce = startNonce;
    while (activeRunId === runId) {
      const result = bench_create_with_seed_cpu_worker(
        base,
        owner,
        prefix,
        nextStartNonce,
        workerIndex,
        workerCount,
        durationMs,
      );
      self.postMessage({ ok: true, done: false, workerIndex, result });
      nextStartNonce = (nextStartNonce + result.attempts * workerCount) >>> 0;
      if (!forever) {
        activeRunId = null;
      }
    }
    self.postMessage({ ok: true, done: true, workerIndex });
  } catch (error) {
    self.postMessage({
      ok: false,
      workerIndex,
      error: error?.message || String(error),
    });
  }
};
