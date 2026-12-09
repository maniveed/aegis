import http from "k6/http";
import { check, sleep } from "k6";
import { Rate, Trend } from "k6/metrics";
import { BASE_URL, ORBIT_KEY, authHeaders, checkChatOk, pickQuery, postChat } from "./common.js";

export const chatDuration = new Trend("smoke_chat_duration_ms", true);
export const unexpectedErrors = new Rate("smoke_unexpected_errors");

export const options = {
  vus: Number(__ENV.K6_SMOKE_VUS || 1),
  duration: __ENV.K6_SMOKE_DURATION || "20s",
  thresholds: {
    http_req_failed: ["rate==0"],
    smoke_unexpected_errors: ["rate==0"],
    "http_req_duration{route:/v1/chat}": ["p(95)<1500"],
  },
};

export default function () {
  const ready = http.get(`${BASE_URL}/v1/readyz`, { tags: { route: "/v1/readyz" } });
  const readyOk = check(ready, { "readyz 200": (r) => r.status === 200 });
  if (!readyOk) {
    unexpectedErrors.add(1);
    return;
  }

  if (ORBIT_KEY) {
    const q = pickQuery(__ITER);
    const res = postChat(ORBIT_KEY, q, { tags: { route: "/v1/chat" } });
    chatDuration.add(res.timings.duration);
    const ok = checkChatOk(res, "smoke_chat");

    const search = http.post(
      `${BASE_URL}/v1/search`,
      JSON.stringify({ query: "Q3 Strategic Risk Memo", top_k: 4 }),
      { headers: authHeaders(ORBIT_KEY), tags: { route: "/v1/search" } }
    );
    const searchOk = check(search, { "smoke_search: status 200": (r) => r.status === 200 });
    unexpectedErrors.add(ok && searchOk ? 0 : 1);
  } else {
    unexpectedErrors.add(0);
  }

  sleep(0.25);
}
