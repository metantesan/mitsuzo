#![allow(unreachable_code)]

mod account;
mod bundle_web;
mod capsule_online_web;
mod capsule_web;
mod components;
mod pwa;
mod utils;
mod views;
use crate::account::{
    AccountSession, RecipientEphemeral, RecipientTarget, account_view as AccountPage,
    user_view as UserPage,
};
use crate::utils::do_xhr_get;
use crate::views::paste_view as P;
use crate::views::{
    app_layout, benchmark_view as Benchmark, docs_view as Docs, home_view as Home,
    local_view as Local, paste_view as Paste,
};
use components::PopupContext;
use dioxus::prelude::*;
use dioxus_i18n::prelude::*;
use mitsuzo_types::GetStatsResponse;
use unic_langid::langid;

pub const BASE_URL: &str = match option_env!("BASE_URL") {
    Some(url) => url,
    None => "http://localhost:3030",
};

#[derive(Routable, Clone, PartialEq)]
#[rustfmt::skip]
enum Route {
    #[layout(app_layout)]
    #[route("/")]
    Home {},
    #[route("/docs")]
    Docs {},
    #[route("/benchmark")]
    Benchmark {},
    #[route("/local")]
    Local {},
    #[route("/paste/:id")]
    Paste { id: String },
   #[route("/p/:id")]
   P{id:String},
    #[route("/user/:id")]
    UserPage { id: String },
    #[route("/account")]
    AccountPage {},
}

pub fn sanitize_id(id: &str) -> String {
    id.chars()
        .filter(|c| {
            !matches!(
                c,
                '\u{2066}'
                    | '\u{2067}'
                    | '\u{2068}'
                    | '\u{2069}'
                    | '\u{200E}'
                    | '\u{200F}'
                    | '\u{202A}'
                    | '\u{202B}'
                    | '\u{202C}'
                    | '\u{202D}'
                    | '\u{202E}'
            )
        })
        .collect()
}

fn main() {
    wasm_logger::init(wasm_logger::Config::default());
    pwa::register_service_worker();

    if let Some(window) = web_sys::window()
        && let Some(storage) = window.session_storage().ok().flatten()
        && let Ok(hash) = window.location().hash()
        && !hash.is_empty()
        && hash != "#"
    {
        let _ = storage.set_item("paste_hash", &hash);
    }

    dioxus::launch(app);
}

fn app() -> Element {
    let default_lang = web_sys::window()
        .and_then(|w| w.local_storage().ok().flatten())
        .and_then(|s| s.get_item("mitsuzo-lang").ok().flatten())
        .filter(|v| v == "fa-IR")
        .map(|_| langid!("fa-IR"))
        .unwrap_or(langid!("en-US"));

    use_init_i18n(|| {
        I18nConfig::new(default_lang)
            .with_locale((langid!("en-US"), include_str!("i18n/en-US.ftl")))
            .with_locale((langid!("fa-IR"), include_str!("i18n/fa-IR.ftl")))
    });

    let popup_ctx = use_signal(PopupContext::new);
    use_context_provider(|| popup_ctx);

    let account_session: Signal<Option<AccountSession>> = use_signal(|| None);
    use_context_provider(|| account_session);

    let recipient_target: Signal<Option<RecipientTarget>> = use_signal(|| None);
    use_context_provider(|| recipient_target);

    let recipient_ephemerals: Signal<Vec<RecipientEphemeral>> = use_signal(Vec::new);
    use_context_provider(|| recipient_ephemerals);

    let mut stats: Signal<Option<GetStatsResponse>> = use_signal(|| None);
    use_context_provider(|| stats);

    // Install document head metadata and the stylesheet with direct DOM calls.
    // Dioxus's document elements evaluate JavaScript through `new Function()`,
    // which the release CSP blocks.
    use_hook(install_document_head);

    use_future(move || async move {
        let result = do_xhr_get(&format!("{}/api/paste/stats", BASE_URL), vec![], |_, _| {}).await;
        if let Ok(response) = result
            && response.status >= 200
            && response.status < 300
            && let Some(body) = response.body
            && let Ok(decoded) = bitcode::decode::<GetStatsResponse>(&body)
        {
            stats.set(Some(decoded));
        }
    });

    rsx! {
        Router::<Route> {}
    }
}

fn install_document_head() {
    let Some(document) = web_sys::window().and_then(|window| window.document()) else {
        return;
    };
    document.set_title("Mitsuzo — Private encrypted sharing");
    let Some(head) = document.head() else {
        return;
    };
    let metas = [
        (
            "name",
            "description",
            "Send secrets and files privately. Mitsuzo encrypts in your browser or CLI before upload, then expires or burns the share. Open source and self-hostable.",
        ),
        ("name", "theme-color", "#0a0a10"),
        ("property", "og:type", "website"),
        (
            "property",
            "og:title",
            "Mitsuzo — Private encrypted sharing",
        ),
        (
            "property",
            "og:description",
            "Send secrets and files privately. Encrypt before upload, set an expiry, and keep the plaintext off the server.",
        ),
        ("name", "twitter:card", "summary"),
        (
            "name",
            "twitter:title",
            "Mitsuzo — Private encrypted sharing",
        ),
        (
            "name",
            "twitter:description",
            "Encrypt secrets and files before upload. No account required; open source and self-hostable.",
        ),
    ];
    for (attribute, key, content) in metas {
        if let Ok(element) = document.create_element("meta") {
            let _ = element.set_attribute(attribute, key);
            let _ = element.set_attribute("content", content);
            let _ = head.append_child(&element);
        }
    }
    if let Ok(link) = document.create_element("link") {
        let _ = link.set_attribute("rel", "stylesheet");
        let _ = link.set_attribute("href", &asset!("assets/tailwind.css").to_string());
        let _ = head.append_child(&link);
    }
    if let Ok(manifest) = document.create_element("link") {
        let _ = manifest.set_attribute("rel", "manifest");
        let _ = manifest.set_attribute("href", "/manifest.webmanifest");
        let _ = head.append_child(&manifest);
    }
    if let Ok(preload) = document.create_element("link") {
        let _ = preload.set_attribute("rel", "preload");
        let _ = preload.set_attribute("as", "image");
        let _ = preload.set_attribute("href", &asset!("assets/workflow.svg").to_string());
        let _ = head.append_child(&preload);
    }
}
