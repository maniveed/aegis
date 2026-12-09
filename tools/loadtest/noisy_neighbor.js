import http from "k6/http";
import { Counter, Rate, Trend } from "k6/metrics";
import { NOISY_A_KEY, STEADY_B_KEY, pickQuery, postChat } from "./common.js";

http.setResponseCallback(http.expectedStatuses(200, 429));

export const soloLatencyB = new Trend("noisy_b_solo_ms", true);
export const floodLatencyB = new Trend("noisy_b_flood_ms", true);
export const flood429CountA = new Counter("noisy_a_429_count");
export const steadyErrorsB = new Rate("noisy_b_error_rate");

const PHASE_SECS = Number(__ENV.K6_NOISY_PHASE_SECONDS || 15);
const B_RATE = Number(__ENV.K6_NOISY_B_RATE || 4);
const A_RATE = Number(__ENV.K6_NOISY_A_RATE || 60);

export const options = {
  scenarios: {
    b_solo_baseline: {
      executor: "constant-arrival-rate",
      exec: "runSteadyBSolo",
      rate: B_RATE,
      timeUnit: "1s",
      duration: `${PHASE_SECS}s`,
      startTime: "0s",
      preAllocatedVUs: 10,
      maxVUs: 30,
    },
    b_during_flood: {
      executor: "constant-arrival-rate",
      exec: "runSteadyBFlood",
      rate: B_RATE,
      timeUnit: "1s",
      duration: `${PHASE_SECS}s`,
      startTime: `${PHASE_SECS + 2}s`,
      preAllocatedVUs: 10,
      maxVUs: 30,
    },
    a_noisy_flood: {
      executor: "constant-arrival-rate",
      exec: "runNoisyA",
      rate: A_RATE,
      timeUnit: "1s",
      duration: `${PHASE_SECS}s`,
      startTime: `${PHASE_SECS + 2}s`,
      preAllocatedVUs: 40,
      maxVUs: 160,
    },
  },
  thresholds: {
    noisy_b_error_rate: ["rate<0.01"],
    noisy_a_429_count: ["count>0"],
  },
};

export function runSteadyBSolo() {
  const res = postChat(STEADY_B_KEY, pickQuery(__ITER), {
    tags: { route: "/v1/chat", tenant: "steady_b_solo" },
  });
  soloLatencyB.add(res.timings.duration);
  steadyErrorsB.add(res.status === 200 ? 0 : 1);
}

export function runSteadyBFlood() {
  const res = postChat(STEADY_B_KEY, pickQuery(__ITER), {
    tags: { route: "/v1/chat", tenant: "steady_b_flood" },
  });
  floodLatencyB.add(res.timings.duration);
  steadyErrorsB.add(res.status === 200 ? 0 : 1);
}

export function runNoisyA() {
  const res = postChat(NOISY_A_KEY, pickQuery(__ITER), {
    tags: { route: "/v1/chat", tenant: "noisy_a" },
    timeout: "10s",
  });
  if (res.status === 429) {
    flood429CountA.add(1);
  }
}
