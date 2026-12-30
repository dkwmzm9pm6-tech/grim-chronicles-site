/* Grim Chronicles — TikTok token service (Cloudflare Worker)
 *
 * The TikTok client secret can never sit in the static site's JavaScript, so
 * every call that needs it (or that TikTok expects from a server) runs here:
 *
 *   GET  /auth/login       → 302 to TikTok's OAuth authorize page (Login Kit)
 *   POST /auth/callback    → exchange the OAuth code for tokens
 *   GET  /creator-info     → proxy: POST /v2/post/publish/creator_info/query/
 *   POST /publish          → init a Direct Post (FILE_UPLOAD), PUT the chunks,
 *                            return { publish_id }
 *   GET  /publish/status   → proxy: POST /v2/post/publish/status/fetch/
 *
 * Secrets live ONLY in Worker environment variables (never in code):
 *   TIKTOK_CLIENT_KEY, TIKTOK_CLIENT_SECRET
 * Set them with:  wrangler secret put TIKTOK_CLIENT_KEY   (etc.)
 * Until they are set, every endpoint answers 501 "server_not_configured" —
 * that is the correct, expected behaviour before the sandbox step.
 *
 * The site pages call this service from https://grimchroniclesofficial.com
 * only; CORS is locked to that origin. The WORKER_BASE constant in
 * /tiktok/index.html and /tiktok/callback/index.html must equal this
 * worker's deployed origin.
 */

const TIKTOK_API = "https://open.tiktokapis.com";
const TIKTOK_AUTH = "https://www.tiktok.com/v2/auth/authorize/";
const REDIRECT_URI = "https://grimchroniclesofficial.com/tiktok/callback";
const SITE_ORIGIN = "https://grimchroniclesofficial.com";
const SCOPES = "user.info.basic,video.publish,video.upload";
const CHUNK = 10 * 1024 * 1024; // 10 MB upload chunks

function corsHeaders(req) {
  const origin = req.headers.get("Origin") || "";
  const h = { "Access-Control-Allow-Methods": "GET, POST, OPTIONS", "Access-Control-Allow-Headers": "Authorization, Content-Type", "Vary": "Origin" };
  if (origin === SITE_ORIGIN || origin === "https://www.grimchroniclesofficial.com") h["Access-Control-Allow-Origin"] = SITE_ORIGIN;
  return h;
}
function json(req, status, obj) {
  return new Response(JSON.stringify(obj), { status, headers: { "Content-Type": "application/json", ...corsHeaders(req) } });
}
const configured = env => Boolean(env.TIKTOK_CLIENT_KEY && env.TIKTOK_CLIENT_SECRET);
const notConfigured = req => json(req, 501, {
  error: "server_not_configured",
  error_description: "TikTok client key/secret are not set in the token service environment yet. See DEMO-RUNBOOK.md."
});
function bearer(req) {
  const a = req.headers.get("Authorization") || "";
  return a.startsWith("Bearer ") ? a.slice(7).trim() : null;
}
async function tiktokJSON(path, token, body) {
  const res = await fetch(TIKTOK_API + path, {
    method: "POST",
    headers: { "Authorization": "Bearer " + token, "Content-Type": "application/json; charset=UTF-8" },
    body: JSON.stringify(body || {})
  });
  const data = await res.json().catch(() => ({}));
  return { status: res.status, data };
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";

    if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: corsHeaders(req) });

    if (path === "/" && req.method === "GET") {
      return new Response("Grim Chronicles TikTok token service. Endpoints: /auth/login, /auth/callback, /creator-info, /publish, /publish/status.\n",
        { headers: { "Content-Type": "text/plain" } });
    }

    /* ---- Login Kit: start OAuth ---- */
    if (path === "/auth/login" && req.method === "GET") {
      if (!configured(env)) return Response.redirect(SITE_ORIGIN + "/tiktok/?auth_error=server_not_configured", 302);
      const state = crypto.randomUUID();
      const auth = new URL(TIKTOK_AUTH);
      auth.searchParams.set("client_key", env.TIKTOK_CLIENT_KEY);
      auth.searchParams.set("scope", SCOPES);
      auth.searchParams.set("response_type", "code");
      auth.searchParams.set("redirect_uri", REDIRECT_URI);
      auth.searchParams.set("state", state);
      return Response.redirect(auth.toString(), 302);
    }

    /* ---- Login Kit: exchange code for tokens ---- */
    if (path === "/auth/callback" && req.method === "POST") {
      if (!configured(env)) return notConfigured(req);
      const body = await req.json().catch(() => ({}));
      if (!body.code) return json(req, 400, { error: "missing_code", error_description: "No authorization code was supplied." });
      const form = new URLSearchParams({
        client_key: env.TIKTOK_CLIENT_KEY,
        client_secret: env.TIKTOK_CLIENT_SECRET,
        code: body.code,
        grant_type: "authorization_code",
        redirect_uri: REDIRECT_URI
      });
      const res = await fetch(TIKTOK_API + "/v2/oauth/token/", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: form.toString()
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || data.error) {
        return json(req, 400, { error: data.error || "token_exchange_failed", error_description: data.error_description || "TikTok rejected the code exchange." });
      }
      return json(req, 200, {
        access_token: data.access_token,
        open_id: data.open_id,
        scope: data.scope,
        expires_in: data.expires_in,
        refresh_expires_in: data.refresh_expires_in
        // NOTE (demo scope): the refresh token is deliberately NOT returned to
        // the browser. For production, store tokens server-side (KV/D1) here.
      });
    }

    /* ---- Creator info (posting-screen UX rules) ---- */
    if (path === "/creator-info" && req.method === "GET") {
      const token = bearer(req);
      if (!token) return json(req, 401, { error: "missing_access_token", error_description: "Sign in with TikTok first." });
      if (!configured(env)) return notConfigured(req);
      const { status, data } = await tiktokJSON("/v2/post/publish/creator_info/query/", token, {});
      return json(req, status, data);
    }

    /* ---- Direct Post: init + upload chunks ---- */
    if (path === "/publish" && req.method === "POST") {
      const token = bearer(req);
      if (!token) return json(req, 401, { error: "missing_access_token", error_description: "Sign in with TikTok first." });
      if (!configured(env)) return notConfigured(req);
      const form = await req.formData().catch(() => null);
      if (!form || !form.get("video")) return json(req, 400, { error: "missing_video", error_description: "A video file is required." });
      const privacy = form.get("privacy_level");
      if (!privacy) return json(req, 400, { error: "missing_privacy_level", error_description: "A privacy level must be chosen — the app never defaults one." });
      const file = form.get("video");
      const buf = await file.arrayBuffer(); // demo-sized files; Workers free memory is 128 MB
      const size = buf.byteLength;
      // TikTok rule: a file of 64 MB or less uploads as ONE chunk
      // (chunk_size == video_size, total_chunk_count == 1). Multi-chunk
      // counts on smaller files are rejected ("total chunk count is invalid").
      const SINGLE_CHUNK_MAX = 64 * 1024 * 1024;
      const chunkSize = size <= SINGLE_CHUNK_MAX ? size : CHUNK;
      const totalChunks = Math.max(1, Math.ceil(size / chunkSize));
      const init = await tiktokJSON("/v2/post/publish/video/init/", token, {
        post_info: {
          title: form.get("title") || "",
          privacy_level: privacy,
          disable_comment: form.get("disable_comment") === "true",
          disable_duet: form.get("disable_duet") === "true",
          disable_stitch: form.get("disable_stitch") === "true",
          brand_content_toggle: form.get("brand_content_toggle") === "true",
          brand_organic_toggle: form.get("brand_organic_toggle") === "true",
          is_aigc: false
        },
        source_info: { source: "FILE_UPLOAD", video_size: size, chunk_size: chunkSize, total_chunk_count: totalChunks }
      });
      if (init.status !== 200 || !(init.data.data && init.data.data.publish_id)) {
        const e = init.data.error || {};
        return json(req, 502, { error: e.code || "init_failed", error_description: e.message || "TikTok refused to start the post." });
      }
      const publishId = init.data.data.publish_id;
      const uploadUrl = init.data.data.upload_url;
      for (let i = 0; i < totalChunks; i++) {
        const start = i * chunkSize;
        const end = Math.min(start + chunkSize, size) - 1;
        const put = await fetch(uploadUrl, {
          method: "PUT",
          headers: {
            "Content-Type": "video/mp4",
            "Content-Length": String(end - start + 1),
            "Content-Range": `bytes ${start}-${end}/${size}`
          },
          body: buf.slice(start, end + 1)
        });
        if (!(put.status === 201 || put.status === 206 || put.ok)) {
          return json(req, 502, { error: "upload_failed", error_description: "Chunk " + (i + 1) + " of " + totalChunks + " failed with HTTP " + put.status + ".", publish_id: publishId });
        }
      }
      return json(req, 200, { publish_id: publishId });
    }

    /* ---- Publish status ---- */
    if (path === "/publish/status" && req.method === "GET") {
      const token = bearer(req);
      if (!token) return json(req, 401, { error: "missing_access_token", error_description: "Sign in with TikTok first." });
      if (!configured(env)) return notConfigured(req);
      const publishId = url.searchParams.get("publish_id");
      if (!publishId) return json(req, 400, { error: "missing_publish_id" });
      const { status, data } = await tiktokJSON("/v2/post/publish/status/fetch/", token, { publish_id: publishId });
      return json(req, status, data);
    }

    return json(req, 404, { error: "not_found", error_description: "Unknown endpoint: " + path });
  }
};
