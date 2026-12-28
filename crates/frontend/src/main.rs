#![allow(unreachable_code)]

mod account;
mod bundle_web;
mod components;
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
    paste_view as Paste,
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

    // Set the document title with a direct DOM call. Dioxus's document::Title
    // goes through `new Function()`, which the release CSP blocks.
    use_hook(|| {
        if let Some(document) = web_sys::window().and_then(|window| window.document()) {
            document.set_title("Mitsuzo — Private encrypted sharing");
        }
    });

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
        document::Meta {
            name: "description",
            content: "Send secrets and files privately. Mitsuzo encrypts in your browser or CLI before upload, then expires or burns the share. Open source and self-hostable."
        }
        document::Meta { name: "theme-color", content: "#0a0a10" }
        document::Meta { property: "og:type", content: "website" }
        document::Meta { property: "og:title", content: "Mitsuzo — Private encrypted sharing" }
        document::Meta {
            property: "og:description",
            content: "Send secrets and files privately. Encrypt before upload, set an expiry, and keep the plaintext off the server."
        }
        document::Meta { name: "twitter:card", content: "summary" }
        document::Meta { name: "twitter:title", content: "Mitsuzo — Private encrypted sharing" }
        document::Meta {
            name: "twitter:description",
            content: "Encrypt secrets and files before upload. No account required; open source and self-hostable."
        }
        document::Link { rel: "preconnect", href: "https://fonts.googleapis.com" }
        document::Link { rel: "preconnect", href: "https://fonts.gstatic.com", crossorigin: "anonymous" }
        document::Link {
            rel: "stylesheet",
            href: "https://fonts.googleapis.com/css2?family=Karla:ital,wght@0,300;0,400;0,500;0,600;0,700;0,800;1,400&family=JetBrains+Mono:ital,wght@0,400;0,500;0,600;1,400&display=swap"
        }
        document::Stylesheet { href: asset!("assets/tailwind.css") }
        Router::<Route> {}
    }
}
