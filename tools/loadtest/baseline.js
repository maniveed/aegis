import { check } from "k6";
import { Rate, Trend } from "k6/metrics";
import { ORBIT_KEY, VERTEX_KEY, checkChatOk, pickQuery, postChat } from "./common.js";

export const baselineLatency = new Trend("baseline_chat_ms", true);
export const baselineErrors = new Rate("baseline_error_rate");

const RATE = Number(__ENV.K6_BASELINE_RATE || 20);
const DURATION = __ENV.K6_BASELINE_DURATION || "30s";

export const options = {
  scenarios: {
    baseline_open_model: {
      executor: "constant-arrival-rate",
      rate: RATE,
      timeUnit: "1s",
      duration: DURATION,
      preAllocatedVUs: Number(__ENV.K6_PRE_VUS || 30),
      maxVUs: Number(__ENV.K6_MAX_VUS || 120),
    },
  },
  thresholds: {
    http_req_failed: ["rate<0.01"],
    baseline_error_rate: ["rate<0.01"],
    baseline_chat_ms: [`p(95)<${Number(__ENV.K6_BASELINE_P95_BUDGET || 400)}`],
  },
};

export default function () {
  const key = __ITER % 2 === 0 || !VERTEX_KEY ? ORBIT_KEY : VERTEX_KEY;
  const res = postChat(key, pickQuery(__ITER), { tags: { route: "/v1/chat", scenario: "baseline" } });
  baselineLatency.add(res.timings.duration);
  const ok = check(res, { "baseline: status 200": (r) => r.status === 200 }) && checkChatOk(res, "baseline");
  baselineErrors.add(ok ? 0 : 1);
}
