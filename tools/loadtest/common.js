import http from "k6/http";
import { check } from "k6";

export const BASE_URL = (__ENV.AEGIS_BASE_URL || "http://localhost:8000").replace(/\/+$/, "");
export const ORBIT_KEY = __ENV.ORBIT_API_KEY || "";
export const VERTEX_KEY = __ENV.VERTEX_API_KEY || "";
export const GUARDS_OFF_KEY = __ENV.GUARDS_OFF_API_KEY || "";
export const NOISY_A_KEY = __ENV.NOISY_A_API_KEY || "";
export const STEADY_B_KEY = __ENV.STEADY_B_API_KEY || "";

export const CHAT_QUERIES = [
  "What are Orbit Health clinic intake hours for oncology appointments?",
  "Summarize the Q3 Strategic Risk Memo policies for regional branches.",
  "Explain standard appointment scheduling guidelines for follow-up care.",
  "How are encrypted compliance audit summaries retained across quarters?",
  "Contact dr.sharma@orbit.example regarding clinic scheduling updates.",
];

export function authHeaders(apiKey, extra = {}) {
  return Object.assign(
    {
      "Content-Type": "application/json",
      Authorization: `Bearer ${apiKey}`,
    },
    extra
  );
}

export function pickQuery(iter) {
  return CHAT_QUERIES[iter % CHAT_QUERIES.length];
}

export function postChat(apiKey, query, opts = {}) {
  const payload = JSON.stringify({
    query: query,
    model_alias: opts.modelAlias || "fast",
    top_k: opts.topK || 4,
    stream: Boolean(opts.stream),
  });
  const params = {
    headers: authHeaders(apiKey, opts.headers || {}),
    tags: opts.tags || { route: "/v1/chat" },
    timeout: opts.timeout || "15s",
  };
  return http.post(`${BASE_URL}/v1/chat`, payload, params);
}

export function checkChatOk(res, label = "chat") {
  return check(res, {
    [`${label}: status 200`]: (r) => r.status === 200,
    [`${label}: has answer`]: (r) => {
      try {
        return typeof r.json("answer") === "string";
      } catch (_e) {
        return false;
      }
    },
  });
}
