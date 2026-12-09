import http from "k6/http";
import { Counter, Rate, Trend } from "k6/metrics";
import { NOISY_A_KEY, ORBIT_KEY, pickQuery, postChat } from "./common.js";

http.setResponseCallback(http.expectedStatuses(200, 429));

export const spikeLatency = new Trend("spike_chat_ms", true);
export const spike5xxRate = new Rate("spike_5xx_rate");
export const spike429Rate = new Rate("spike_429_rate");
export const spike429Count = new Counter("spike_429_count");

const STEADY_RATE = Number(__ENV.K6_SPIKE_BASE_RATE || 10);
const BURST_RATE = Number(__ENV.K6_SPIKE_BURST_RATE || 160);

export const options = {
  scenarios: {
    spike_ramp: {
      executor: "ramping-arrival-rate",
      startRate: STEADY_RATE,
      timeUnit: "1s",
      preAllocatedVUs: 60,
      maxVUs: 240,
      stages: [
        { target: STEADY_RATE, duration: __ENV.K6_SPIKE_WARM || "5s" },
        { target: BURST_RATE, duration: __ENV.K6_SPIKE_HOLD || "10s" },
        { target: STEADY_RATE, duration: __ENV.K6_SPIKE_COOL || "5s" },
      ],
    },
  },
  thresholds: {
    spike_5xx_rate: ["rate<0.01"],
    spike_429_rate: ["rate>0.01"],
  },
};

export default function () {
  const key = NOISY_A_KEY || ORBIT_KEY;
  const res = postChat(key, pickQuery(__ITER), {
    tags: { route: "/v1/chat", scenario: "spike" },
    timeout: "10s",
  });
  spikeLatency.add(res.timings.duration);
  const isErr = res.status === 0 || res.status >= 500;
  const is429 = res.status === 429;
  spike5xxRate.add(isErr ? 1 : 0);
  spike429Rate.add(is429 ? 1 : 0);
  if (is429) {
    spike429Count.add(1);
  }
}
