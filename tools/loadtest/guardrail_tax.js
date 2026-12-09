import { Rate, Trend } from "k6/metrics";
import { GUARDS_OFF_KEY, ORBIT_KEY, pickQuery, postChat } from "./common.js";

export const guardsOnLatency = new Trend("guards_on_ms", true);
export const guardsOffLatency = new Trend("guards_off_ms", true);
export const guardTaxErrors = new Rate("guard_tax_error_rate");

const RATE = Number(__ENV.K6_GUARD_TAX_RATE || 12);
const PHASE_SECS = Number(__ENV.K6_GUARD_TAX_SECONDS || 15);

export const options = {
  scenarios: {
    guards_on: {
      executor: "constant-arrival-rate",
      exec: "runGuardsOn",
      rate: RATE,
      timeUnit: "1s",
      duration: `${PHASE_SECS}s`,
      startTime: "0s",
      preAllocatedVUs: 20,
      maxVUs: 60,
    },
    guards_off: {
      executor: "constant-arrival-rate",
      exec: "runGuardsOff",
      rate: RATE,
      timeUnit: "1s",
      duration: `${PHASE_SECS}s`,
      startTime: `${PHASE_SECS + 2}s`,
      preAllocatedVUs: 20,
      maxVUs: 60,
    },
  },
  thresholds: {
    guard_tax_error_rate: ["rate<0.01"],
  },
};

export function runGuardsOn() {
  const res = postChat(ORBIT_KEY, pickQuery(__ITER), {
    tags: { route: "/v1/chat", stance: "guards_on" },
  });
  guardsOnLatency.add(res.timings.duration);
  guardTaxErrors.add(res.status === 200 ? 0 : 1);
}

export function runGuardsOff() {
  const res = postChat(GUARDS_OFF_KEY || ORBIT_KEY, pickQuery(__ITER), {
    tags: { route: "/v1/chat", stance: "guards_off" },
  });
  guardsOffLatency.add(res.timings.duration);
  guardTaxErrors.add(res.status === 200 ? 0 : 1);
}
