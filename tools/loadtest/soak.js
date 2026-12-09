import { check } from "k6";
import { Rate, Trend } from "k6/metrics";
import { ORBIT_KEY, VERTEX_KEY, checkChatOk, pickQuery, postChat } from "./common.js";

export const soakLatency = new Trend("soak_chat_ms", true);
export const soakErrors = new Rate("soak_error_rate");

const SOAK_RATE = Number(__ENV.K6_SOAK_RATE || 15);
const SOAK_DURATION = __ENV.K6_SOAK_DURATION || "60s";

export const options = {
  scenarios: {
    soak_sustained: {
      executor: "constant-arrival-rate",
      rate: SOAK_RATE,
      timeUnit: "1s",
      duration: SOAK_DURATION,
      preAllocatedVUs: Math.max(15, SOAK_RATE * 2),
      maxVUs: Math.max(40, SOAK_RATE * 4),
    },
  },
  thresholds: {
    http_req_failed: ["rate<0.01"],
    soak_error_rate: ["rate<0.01"],
  },
};

export default function () {
  const key = __ITER % 2 === 0 || !VERTEX_KEY ? ORBIT_KEY : VERTEX_KEY;
  const res = postChat(key, pickQuery(__ITER), {
    tags: { route: "/v1/chat", scenario: "soak" },
    timeout: "15s",
  });
  soakLatency.add(res.timings.duration);
  const ok = check(res, { "soak: status 200": (r) => r.status === 200 }) && checkChatOk(res, "soak");
  soakErrors.add(ok ? 0 : 1);
}
