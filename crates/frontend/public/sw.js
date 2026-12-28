// Versioned service worker for Mitsuzo Local. Only same-origin static shell
// assets are precached. API responses, local capsule ciphertext API URLs, and
// any plaintext/credentials are never cached here.
const CACHE_VERSION = "mitsuzo-static-v0.17.0-1";
const STATIC_URLS = [
  "/",
  "/index.html",
  "/manifest.webmanifest",
  "/icons/icon-192.png",
  "/icons/icon-512.png",
];

async function precacheAssets() {
  const cache = await caches.open(CACHE_VERSION);
  const urls = new Set(STATIC_URLS);
  let html = "";
  try {
    const response = await fetch("/index.html", { cache: "reload" });
    if (response.ok) {
      html = await response.text();
      for (const match of html.matchAll(/(?:src|href)="([^"]+)"/g)) {
        const raw = match[1];
        if (!raw || raw.startsWith("data:") || raw.startsWith("http:") || raw.startsWith("https:")) continue;
        const url = new URL(raw, self.location.origin);
        if (url.origin === self.location.origin && !url.pathname.startsWith("/api/")) {
          urls.add(url.pathname);
        }
      }
    }
  } catch (_) {
    // Installation still caches the core shell if index is temporarily unavailable.
  }
  // Discover the hashed WebAssembly companion referenced by the JS bundle.
  for (const url of Array.from(urls)) {
    if (!url.endsWith(".js")) continue;
    try {
      const response = await fetch(url, { cache: "reload" });
      if (response.ok) {
        const text = await response.text();
        for (const match of text.matchAll(/(?:^|["'\/ ])([A-Za-z0-9_.-]+_bg-[a-z0-9]+\.wasm|[A-Za-z0-9_.-]+-[a-z0-9]{12,}\.wasm)/g)) {
          urls.add("/assets/" + match[1]);
        }
      }
    } catch (_) {}
  }
  for (const url of Array.from(urls)) {
    try {
      const response = await fetch(url, { cache: "reload" });
      if (response.ok && response.type === "basic") {
        await cache.put(url, response.clone());
        if (url.endsWith(".css")) {
          const css = await response.text();
          for (const match of css.matchAll(/url\(["']?([^"')]+)["']?\)/g)) {
            const raw = match[1];
            if (!raw || raw.startsWith("data:")) continue;
            const assetUrl = new URL(raw, new URL(url, self.location.origin));
            if (assetUrl.origin === self.location.origin && !assetUrl.pathname.startsWith("/api/")) {
              try {
                const assetResponse = await fetch(assetUrl.pathname, { cache: "reload" });
                if (assetResponse.ok && assetResponse.type === "basic") {
                  await cache.put(assetUrl.pathname, assetResponse.clone());
                }
              } catch (_) {}
            }
          }
        }
      }
    } catch (_) {}
  }
  return urls.size;
}

self.addEventListener("install", (event) => {
  event.waitUntil(
    (async () => {
      await precacheAssets();
      await self.skipWaiting();
    })()
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    (async () => {
      const keys = await caches.keys();
      await Promise.all(
        keys
          .filter((key) => key.startsWith("mitsuzo-static-") && key !== CACHE_VERSION)
          .map((key) => caches.delete(key))
      );
      await self.clients.claim();
    })()
  );
});

self.addEventListener("message", (event) => {
  const data = event.data || {};
  if (data.type !== "PRECACHE_ASSETS" || !Array.isArray(data.urls)) return;
  const source = event.source;
  event.waitUntil(
    (async () => {
      const cache = await caches.open(CACHE_VERSION);
      for (const raw of data.urls) {
        if (typeof raw !== "string") continue;
        let url;
        try {
          url = new URL(raw, self.location.origin);
        } catch (_) {
          continue;
        }
        if (url.origin !== self.location.origin) continue;
        if (
          !(
            url.pathname.startsWith("/assets/") ||
            url.pathname.startsWith("/icons/") ||
            url.pathname === "/manifest.webmanifest" ||
            url.pathname === "/" ||
            url.pathname === "/index.html"
          )
        ) {
          continue;
        }
        try {
          if (await cache.match(url.pathname)) continue;
          const response = await fetch(url.pathname, { cache: "reload" });
          if (response.ok && response.type === "basic") {
            await cache.put(url.pathname, response.clone());
          }
        } catch (_) {}
      }
      if (source && source.postMessage) {
        source.postMessage({ type: "PRECACHE_ASSETS_DONE" });
      }
    })()
  );
});

self.addEventListener("fetch", (event) => {
  const request = event.request;
  if (request.method !== "GET") return;
  const url = new URL(request.url);
  if (url.origin !== self.location.origin) return;
  const path = url.pathname;
  // Never cache API traffic, local capsule cache entries, health endpoints,
  // or sensitive/download endpoints.
  if (
    path.startsWith("/api/") ||
    path.startsWith("/__mitsuzo_local_capsule__/") ||
    path === "/healthz" ||
    path === "/readyz" ||
    path === "/robots.txt" ||
    path === "/install.sh"
  ) {
    return;
  }
  if (request.mode === "navigate") {
    event.respondWith(
      (async () => {
        const cache = await caches.open(CACHE_VERSION);
        const cached = await cache.match("/index.html");
        if (cached) return cached;
        return fetch(request);
      })()
    );
    return;
  }
  if (
    path.startsWith("/assets/") ||
    path.startsWith("/icons/") ||
    path === "/manifest.webmanifest" ||
    path === "/"
  ) {
    event.respondWith(
      (async () => {
        const cache = await caches.open(CACHE_VERSION);
        const cached = await cache.match(request, { ignoreSearch: true });
        if (cached) return cached;
        const response = await fetch(request);
        if (response.ok && response.type === "basic") {
          await cache.put(request, response.clone());
        }
        return response;
      })()
    );
  }
});
