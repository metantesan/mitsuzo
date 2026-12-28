//! Service-worker registration and offline-readiness inspection using direct
//! browser APIs (no eval/new Function, compatible with the strict CSP).

use wasm_bindgen::JsValue;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::{JsFuture, spawn_local};

fn js_error(value: &JsValue) -> String {
    if let Ok(message) = js_sys::Reflect::get(value, &JsValue::from_str("message"))
        && let Some(message) = message.as_string()
    {
        return message;
    }
    value.as_string().unwrap_or_else(|| format!("{value:?}"))
}

fn get(object: &JsValue, name: &str) -> Result<JsValue, String> {
    js_sys::Reflect::get(object, &JsValue::from_str(name)).map_err(|error| js_error(&error))
}

fn method(object: &JsValue, name: &str) -> Result<js_sys::Function, String> {
    get(object, name)?
        .dyn_into::<js_sys::Function>()
        .map_err(|_| format!("browser method {name} is unavailable"))
}

async fn await_js(value: JsValue) -> Result<JsValue, String> {
    let promise = js_sys::Promise::resolve(&value);
    JsFuture::from(promise)
        .await
        .map_err(|error| js_error(&error))
}

fn navigator() -> Result<JsValue, String> {
    let window = web_sys::window().ok_or_else(|| "browser window unavailable".to_string())?;
    get(&JsValue::from(window), "navigator")
}

/// Register the versioned service worker. Safe to call at startup; may return
/// an error in unsupported or insecure contexts without breaking local use.
pub fn register_service_worker() {
    spawn_local(async move {
        let Ok(navigator) = navigator() else {
            return;
        };
        let Ok(service_worker) = get(&navigator, "serviceWorker") else {
            return;
        };
        if service_worker.is_null() || service_worker.is_undefined() {
            return;
        }
        let Ok(register) = method(&service_worker, "register") else {
            return;
        };
        if let Ok(promise) = register.call1(&service_worker, &JsValue::from_str("/sw.js")) {
            let _ = await_js(promise).await;
        }
        // Once the worker is active, wait for the shell's WASM/JS/CSS to load
        // and ask the worker to precache every loaded static asset.
        if let Ok(ready) = get(&service_worker, "ready")
            && let Ok(registration) = await_js(ready).await
        {
            let mut urls = loaded_asset_urls().unwrap_or_else(|_| js_sys::Array::new());
            for _ in 0..24 {
                crate::utils::sleep_ms(250).await;
                urls = loaded_asset_urls().unwrap_or_else(|_| js_sys::Array::new());
                if array_has_required_assets(&urls) {
                    break;
                }
            }
            if let Ok(active) = get(&registration, "active")
                && !active.is_null()
                && !active.is_undefined()
                && let Ok(post_message) = method(&active, "postMessage")
            {
                let payload = js_sys::Object::new();
                let _ = js_sys::Reflect::set(
                    &payload,
                    &JsValue::from_str("type"),
                    &JsValue::from_str("PRECACHE_ASSETS"),
                );
                let _ = js_sys::Reflect::set(&payload, &JsValue::from_str("urls"), &urls);
                let _ = post_message.call1(&active, &payload.into());
            }
        }
    });
}

fn array_has_required_assets(urls: &js_sys::Array) -> bool {
    let mut wasm = false;
    let mut css = false;
    let mut js = false;
    for index in 0..urls.length() {
        if let Some(url) = urls.get(index).as_string() {
            wasm |= url.ends_with(".wasm");
            css |= url.ends_with(".css");
            js |= url.ends_with(".js");
        }
    }
    wasm && css && js
}

fn loaded_asset_urls() -> Result<js_sys::Array, String> {
    let window = web_sys::window().ok_or_else(|| "window unavailable".to_string())?;
    let window_value = JsValue::from(window);
    let document = get(&window_value, "document")?;
    let result = js_sys::Array::new();
    let mut seen = std::collections::HashSet::new();
    let mut push = |value: &str| {
        if let Ok(url) = web_sys::Url::new(value) {
            let path = url.pathname();
            if (path.starts_with("/assets/") || path.starts_with("/icons/"))
                && seen.insert(path.clone())
            {
                result.push(&JsValue::from_str(&path));
            }
        }
    };
    // Loaded stylesheets, scripts, WASM, and preloaded workflow/font assets.
    if let Ok(performance) = get(&window_value, "performance")
        && let Ok(entries_fn) = method(&performance, "getEntriesByType")
        && let Ok(entries) = entries_fn.call1(&performance, &JsValue::from_str("resource"))
        && let Ok(entries) = entries.dyn_into::<js_sys::Array>()
    {
        for index in 0..entries.length() {
            if let Some(name) = get(&entries.get(index), "name")
                .ok()
                .and_then(|value| value.as_string())
            {
                push(&name);
            }
        }
    }
    if let Ok(query) = method(&document, "querySelectorAll")
        && let Ok(nodes) = query.call1(&document, &JsValue::from_str("script[src],link[href]"))
        && let Ok(nodes) = nodes.dyn_into::<js_sys::Array>()
    {
        for index in 0..nodes.length() {
            let node = nodes.get(index);
            for attribute in ["src", "href"] {
                if let Ok(value) = get(&node, attribute)
                    && let Some(value) = value.as_string()
                {
                    push(&value);
                }
            }
        }
    }
    Ok(result)
}

/// True when the service worker is active and the versioned shell cache is
/// populated with the application document.
pub async fn offline_ready() -> bool {
    let Ok(navigator) = navigator() else {
        return false;
    };
    let Ok(service_worker) = get(&navigator, "serviceWorker") else {
        return false;
    };
    if service_worker.is_null() || service_worker.is_undefined() {
        return false;
    }
    let Ok(ready) = get(&service_worker, "ready") else {
        return false;
    };
    let Ok(registration) = await_js(ready).await else {
        return false;
    };
    let active = get(&registration, "active").ok();
    if !active.is_some_and(|value| !value.is_null() && !value.is_undefined()) {
        return false;
    }
    let Ok(global) = get(&JsValue::from(js_sys::global()), "caches") else {
        return false;
    };
    if global.is_null() || global.is_undefined() {
        return false;
    }
    let Ok(keys_method) = method(&global, "keys") else {
        return false;
    };
    let Ok(keys_promise) = keys_method.call0(&global) else {
        return false;
    };
    let Ok(keys_value) = await_js(keys_promise).await else {
        return false;
    };
    let keys = js_sys::Array::from(&keys_value);
    let mut has_index = false;
    let mut has_wasm = false;
    let mut has_css = false;
    let mut has_js = false;
    for index in 0..keys.length() {
        let Some(name) = keys.get(index).as_string() else {
            continue;
        };
        if !name.starts_with("mitsuzo-static-") {
            continue;
        }
        let Ok(open_method) = method(&global, "open") else {
            continue;
        };
        let Ok(open_promise) = open_method.call1(&global, &JsValue::from_str(&name)) else {
            continue;
        };
        let Ok(cache) = await_js(open_promise).await else {
            continue;
        };
        let Ok(cache_keys_method) = method(&cache, "keys") else {
            continue;
        };
        let Ok(cache_keys_promise) = cache_keys_method.call0(&cache) else {
            continue;
        };
        let Ok(cache_keys_value) = await_js(cache_keys_promise).await else {
            continue;
        };
        let requests = js_sys::Array::from(&cache_keys_value);
        for request_index in 0..requests.length() {
            if let Ok(url) = get(&requests.get(request_index), "url")
                && let Some(url) = url.as_string()
            {
                has_index |= url.ends_with("/index.html");
                has_wasm |= url.ends_with(".wasm");
                has_css |= url.ends_with(".css");
                has_js |= url.ends_with(".js");
            }
        }
    }
    has_index && has_wasm && has_css && has_js
}

/// Whether the browser currently reports network connectivity.
pub fn is_online() -> bool {
    navigator()
        .ok()
        .and_then(|navigator| get(&navigator, "onLine").ok())
        .and_then(|value| value.as_bool())
        .unwrap_or(true)
}
