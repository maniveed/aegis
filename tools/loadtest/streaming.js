import { check } from "k6";
import { Counter, Rate, Trend } from "k6/metrics";
import { ORBIT_KEY, VERTEX_KEY, pickQuery, postChat } from "./common.js";

export const sseTtft = new Trend("stream_ttft_ms", true);
export const sseDuration = new Trend("stream_total_ms", true);
export const sseErrors = new Rate("stream_error_rate");
export const sseCompleted = new Counter("stream_completed_count");

const STREAM_VUS = Number(__ENV.K6_STREAM_VUS || 200);

export const options = {
  scenarios: {
    concurrent_sse_streams: {
      executor: "per-vu-iterations",
      vus: STREAM_VUS,
      iterations: Number(__ENV.K6_STREAM_ITERS || 1),
      maxDuration: __ENV.K6_STREAM_MAX_DURATION || "45s",
    },
  },
  thresholds: {
    http_req_failed: ["rate<0.02"],
    stream_error_rate: ["rate<0.02"],
    stream_completed_count: [`count>=${Math.floor(STREAM_VUS * 0.98)}`],
  },
};

export default function () {
  const key = __VU % 2 === 0 || !VERTEX_KEY ? ORBIT_KEY : VERTEX_KEY;
  const res = postChat(key, pickQuery(__VU), {
    stream: true,
    tags: { route: "/v1/chat", scenario: "streaming" },
    headers: { Accept: "text/event-stream" },
    timeout: "30s",
  });
  // timings.waiting approximates time-to-first-byte (initial SSE token/frame holdback release).
  sseTtft.add(res.timings.waiting);
  sseDuration.add(res.timings.duration);

  const ok = check(res, {
    "stream: status 200": (r) => r.status === 200,
    "stream: received token frames": (r) => Boolean(r.body) && r.body.includes("event: token"),
    "stream: completed with done frame": (r) => Boolean(r.body) && r.body.includes("event: done"),
  });
  sseErrors.add(ok ? 0 : 1);
  if (ok) {
    sseCompleted.add(1);
  }
}
