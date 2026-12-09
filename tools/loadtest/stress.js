import http from "k6/http";
import { Counter, Rate, Trend } from "k6/metrics";
import { ORBIT_KEY, VERTEX_KEY, pickQuery, postChat } from "./common.js";

// Accept 200 and 429 cleanly so graceful rate-limiting never falsifies failure rates.
http.setResponseCallback(http.expectedStatuses(200, 429));

const DEFAULT_STEPS = [10, 20, 35, 50, 75, 100];
const STEPS = (__ENV.K6_STRESS_STEPS || DEFAULT_STEPS.join(","))
  .split(",")
  .map((s) => Number(s.trim()))
  .filter((n) => n > 0);
const STEP_SECS = Number(__ENV.K6_STRESS_STEP_SECONDS || 12);

// Pre-register up to 8 stepped metrics so every step's p50/p95/p99 and counts are distinct.
export const stepLat0 = new Trend("step_lat_0", true);
export const stepLat1 = new Trend("step_lat_1", true);
export const stepLat2 = new Trend("step_lat_2", true);
export const stepLat3 = new Trend("step_lat_3", true);
export const stepLat4 = new Trend("step_lat_4", true);
export const stepLat5 = new Trend("step_lat_5", true);
export const stepLat6 = new Trend("step_lat_6", true);
export const stepLat7 = new Trend("step_lat_7", true);
const STEP_LAT_METRICS = [stepLat0, stepLat1, stepLat2, stepLat3, stepLat4, stepLat5, stepLat6, stepLat7];

export const stepOk0 = new Counter("step_ok_0");
export const stepOk1 = new Counter("step_ok_1");
export const stepOk2 = new Counter("step_ok_2");
export const stepOk3 = new Counter("step_ok_3");
export const stepOk4 = new Counter("step_ok_4");
export const stepOk5 = new Counter("step_ok_5");
export const stepOk6 = new Counter("step_ok_6");
export const stepOk7 = new Counter("step_ok_7");
const STEP_OK_COUNTERS = [stepOk0, stepOk1, stepOk2, stepOk3, stepOk4, stepOk5, stepOk6, stepOk7];

export const stepRl0 = new Counter("step_rl_0");
export const stepRl1 = new Counter("step_rl_1");
export const stepRl2 = new Counter("step_rl_2");
export const stepRl3 = new Counter("step_rl_3");
export const stepRl4 = new Counter("step_rl_4");
export const stepRl5 = new Counter("step_rl_5");
export const stepRl6 = new Counter("step_rl_6");
export const stepRl7 = new Counter("step_rl_7");
const STEP_RL_COUNTERS = [stepRl0, stepRl1, stepRl2, stepRl3, stepRl4, stepRl5, stepRl6, stepRl7];

export const stepErr0 = new Counter("step_err_0");
export const stepErr1 = new Counter("step_err_1");
export const stepErr2 = new Counter("step_err_2");
export const stepErr3 = new Counter("step_err_3");
export const stepErr4 = new Counter("step_err_4");
export const stepErr5 = new Counter("step_err_5");
export const stepErr6 = new Counter("step_err_6");
export const stepErr7 = new Counter("step_err_7");
const STEP_ERR_COUNTERS = [stepErr0, stepErr1, stepErr2, stepErr3, stepErr4, stepErr5, stepErr6, stepErr7];

export const stressErrors = new Rate("stress_5xx_or_net_error_rate");
export const stress429Rate = new Rate("stress_429_rate");

const scenarios = {};
STEPS.slice(0, 8).forEach((rps, idx) => {
  scenarios[`step_${idx}_${rps}rps`] = {
    executor: "constant-arrival-rate",
    rate: rps,
    timeUnit: "1s",
    duration: `${STEP_SECS}s`,
    startTime: `${idx * STEP_SECS}s`,
    preAllocatedVUs: Math.min(200, Math.max(20, rps * 2)),
    maxVUs: Math.min(300, Math.max(40, rps * 4)),
    env: { STEP_INDEX: String(idx), STEP_RPS: String(rps) },
  };
});

export const options = {
  scenarios: scenarios,
  thresholds: {
    stress_5xx_or_net_error_rate: ["rate<0.02"],
  },
};

export default function () {
  const stepIdx = Number(__ENV.STEP_INDEX || 0);
  const key = __ITER % 2 === 0 || !VERTEX_KEY ? ORBIT_KEY : VERTEX_KEY;
  const res = postChat(key, pickQuery(__ITER), {
    tags: { route: "/v1/chat", step: String(stepIdx) },
    timeout: "10s",
  });
  const metric = STEP_LAT_METRICS[stepIdx];
  if (metric) {
    metric.add(res.timings.duration);
  }
  const isErr = res.status === 0 || res.status >= 500;
  const is429 = res.status === 429;
  const okC = STEP_OK_COUNTERS[stepIdx];
  const rlC = STEP_RL_COUNTERS[stepIdx];
  const errC = STEP_ERR_COUNTERS[stepIdx];
  if (isErr && errC) {
    errC.add(1);
  } else if (is429 && rlC) {
    rlC.add(1);
  } else if (okC) {
    okC.add(1);
  }
  stressErrors.add(isErr ? 1 : 0);
  stress429Rate.add(is429 ? 1 : 0);
}
