// Runs before the static assets: one canonical host, and the right type for the engines.
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.hostname === "www.frankenaccounting.com") {
      url.hostname = "frankenaccounting.com";
      return Response.redirect(url.href, 308);
    }
    const response = await env.ASSETS.fetch(request);
    if (url.pathname.endsWith(".wasm") && response.ok) {
      // Streaming compilation needs application/wasm; the engines are content-hashed.
      const typed = new Response(response.body, response);
      typed.headers.set("Content-Type", "application/wasm");
      typed.headers.set("Cache-Control", "public, max-age=31536000, immutable");
      return typed;
    }
    return response;
  },
};
