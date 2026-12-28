use base64::Engine;
use bip39::Mnemonic;
use clap::{Parser, Subcommand, ValueEnum};
use colored::*;
use mitsuzo_types::{
    AccountKeyBlob, AccountProfileResponse, AccountRegistrationChallenge, AccountRegistrationProof,
    AccountXWingKeyRequest, AccountXWingKeyResponse, BLAKE3_COMMITMENT_CIPHERTEXT_LEN,
    Blake3CreatePasteRequest, CHUNK_SIZE, ChallengeResponse, ChangePasswordRequest,
    ChunkInfoResponse, CreatePasteHeader, DataType, GetSaltResponse, InitPasteResponse,
    KeyEnvelope, PasteAuthMode, PasteRecipientInfo, RecipientAuthChallenge, RecipientEnvelope,
    RegisterAccountRequest, UPLOAD_CHUNK_SIZE, blake3_metadata_binding, encode_blake3_create,
    split_paste_frame_with_nonce,
};
use mitsuzo_utils::{
    Blake3CommitmentContext, Blake3Hasher, ContentCipherKind, account_id_matches_query,
    compute_burn_receipt, compute_password_hash, decapsulate_xwing_account, derive_account_scalar,
    derive_keys, derive_xwing_account_public_key, encrypt_blake3_commitment, encrypt_setup,
    generate_content_key, get_chunk_bounds, get_ciphertext_size, kid_from_pubkey,
    kid_from_xwing_pubkey, lock_account_key, open_challenge, open_content_key_for_legacy_xwing,
    open_content_key_for_recipient, open_content_key_for_xwing_account, pubkey_from_scalar,
    seal_content_key_for_xwing, unlock_account_key, unwrap_content_key, verify_blake3_commitment,
};
use reqwest::{Client, StatusCode};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;
use tokio::sync::Semaphore;
use zeroize::{Zeroize, Zeroizing};

mod benchmark;

#[derive(Deserialize, Serialize, Default)]
#[serde(default)]
struct Config {
    #[serde(skip_serializing_if = "Option::is_none")]
    base_url: Option<String>,
    #[serde(flatten)]
    extra: BTreeMap<String, serde_yaml::Value>,
}

const DEFAULT_BASE_URL: &str = "http://localhost:3030";
const PARALLELISM: usize = 8;

#[derive(Parser)]
#[command(author, version, about, long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Commands,

    #[arg(short, long)]
    base_url: Option<String>,
}

#[derive(Clone, Copy, ValueEnum)]
enum ContentCipher {
    Chacha,
    Xchacha,
}

#[derive(Subcommand)]
enum Commands {
    Create {
        /// Content encryption algorithm.
        #[arg(long, value_enum, default_value = "xchacha")]
        cipher: ContentCipher,
        #[arg(short, long)]
        file: Option<String>,
        #[arg(short = 'c', long, default_value = "5")]
        try_count: u32,
        #[arg(short, long, default_value = "43200")]
        ttl: u32,
        #[arg(short = 'b', long)]
        burn_after_read: bool,
        /// Encrypt to a user account kid (0x… prefix or full hash) instead of a password.
        #[arg(short = 'T', long)]
        to: Option<String>,
    },
    Get {
        id: String,
        #[arg(short, long)]
        output: Option<String>,
    },
    Passwd {
        id: String,
    },
    Account {
        #[command(subcommand)]
        action: AccountCommand,
    },
    /// View and edit the CLI configuration file.
    Config {
        #[command(subcommand)]
        action: ConfigCommand,
    },
    /// Measure local content cipher throughput without contacting a server.
    Benchmark {
        /// Total data to process in MiB.
        #[arg(long, alias = "size", default_value_t = 8)]
        size_mib: u64,
        /// Chunk size in KiB.
        #[arg(long, alias = "chunk-size", default_value_t = 64)]
        chunk_size_kib: u64,
        /// Cipher to benchmark. Omit to measure both.
        #[arg(long, value_enum)]
        cipher: Option<ContentCipher>,
        /// Worker threads. Defaults to all available CPU cores.
        #[arg(long)]
        threads: Option<usize>,
    },
}

#[derive(Subcommand)]
enum ConfigCommand {
    /// Show the config file currently being used.
    Show,
    /// Print the path used by `config set`.
    Path,
    /// Set a config value, for example `config set base-url https://your-server.example`.
    Set { key: ConfigKey, value: String },
    /// Remove a value from the user config file.
    Unset { key: ConfigKey },
}

#[derive(Clone, Copy, ValueEnum)]
enum ConfigKey {
    BaseUrl,
}

#[derive(Subcommand)]
enum AccountCommand {
    /// Create a new account: generates a 24-word seed phrase, shows it once
    /// for backup, locks the derived key in ~/.config/mitsuzo/account.enc
    /// and registers the public key with the server.
    Register {
        #[arg(short, long)]
        name: String,
    },
    /// Unlock the local account and print its profile.
    Login {},
    /// Recover a local account from an existing seed phrase.
    Import {
        #[arg(short, long)]
        name: String,
        phrase: Option<String>,
    },
}

fn get_config_paths() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Some(config_dir) = dirs::config_dir() {
        paths.push(config_dir.join("mitsuzo/config.yml"));
    }
    if let Some(runtime_dir) = dirs::runtime_dir() {
        paths.push(runtime_dir.join("mitsuzo/config.yml"));
    }
    paths.push(PathBuf::from("/etc/mitsuzo/config.yml"));
    paths
}

fn user_config_path() -> eyre::Result<PathBuf> {
    if let Some(config_dir) = dirs::config_dir() {
        return Ok(config_dir.join("mitsuzo/config.yml"));
    }
    if let Some(runtime_dir) = dirs::runtime_dir() {
        return Ok(runtime_dir.join("mitsuzo/config.yml"));
    }
    eyre::bail!("Could not determine a writable config directory")
}

fn load_config() -> eyre::Result<Option<(PathBuf, Config)>> {
    for path in get_config_paths() {
        let file = match std::fs::File::open(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error.into()),
        };
        let config = serde_yaml::from_reader(file)
            .map_err(|error| eyre::eyre!("Invalid config file {}: {error}", path.display()))?;
        return Ok(Some((path, config)));
    }
    Ok(None)
}

fn write_config(config: &Config) -> eyre::Result<PathBuf> {
    let path = user_config_path()?;
    let parent = path
        .parent()
        .ok_or_else(|| eyre::eyre!("Invalid config path: {}", path.display()))?;
    std::fs::create_dir_all(parent)?;
    let yaml = serde_yaml::to_string(config)?;
    std::fs::write(&path, yaml)?;
    Ok(path)
}

fn validate_base_url(value: &str) -> eyre::Result<String> {
    let value = value.trim();
    let url =
        reqwest::Url::parse(value).map_err(|error| eyre::eyre!("Invalid base URL: {error}"))?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        eyre::bail!("Base URL must be an absolute http:// or https:// URL")
    }
    if !url.username().is_empty() || url.password().is_some() {
        eyre::bail!("Base URL must not contain a username or password")
    }
    if url.query().is_some() || url.fragment().is_some() {
        eyre::bail!("Base URL must not contain a query or fragment")
    }
    Ok(value.trim_end_matches('/').to_string())
}

fn handle_config_command(action: &ConfigCommand) -> eyre::Result<()> {
    match action {
        ConfigCommand::Show => {
            if let Some((path, config)) = load_config()? {
                println!("Config file: {}", path.display());
                print!("{}", serde_yaml::to_string(&config)?);
                if config.base_url.is_none() {
                    println!("base_url is not set in this file.");
                }
            } else {
                println!("No config file found.");
                println!("Set the server with `mitsuzo config set base-url <URL>`.");
            }
        }
        ConfigCommand::Path => println!("{}", user_config_path()?.display()),
        ConfigCommand::Set { key, value } => {
            let mut config = load_config()?.map(|(_, config)| config).unwrap_or_default();
            match key {
                ConfigKey::BaseUrl => config.base_url = Some(validate_base_url(value)?),
            }
            let path = write_config(&config)?;
            println!("Saved config to {}", path.display());
        }
        ConfigCommand::Unset { key } => {
            let mut config = load_config()?.map(|(_, config)| config).unwrap_or_default();
            match key {
                ConfigKey::BaseUrl => config.base_url = None,
            }
            let path = write_config(&config)?;
            println!("Updated config at {}", path.display());
        }
    }
    Ok(())
}

fn account_path() -> PathBuf {
    dirs::config_dir()
        .map(|d| d.join("mitsuzo/account.enc"))
        .unwrap_or_else(|| PathBuf::from("account.enc"))
}

fn read_account_blob() -> eyre::Result<AccountKeyBlob> {
    let bytes = std::fs::read(account_path())?;
    Ok(bitcode::decode(&bytes)?)
}

fn write_account_blob(blob: &AccountKeyBlob) -> eyre::Result<()> {
    if let Some(parent) = account_path().parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(account_path(), bitcode::encode(blob))?;
    Ok(())
}

type UnlockedAccount = ([u8; 32], [u8; 32], [u8; 32], [u8; 32]);

/// Unlock the local account blob with the account password, returning
/// `(scalar, pubkey, legacy_kid, xwing_kid)`.
fn unlock_account(password: &str) -> eyre::Result<UnlockedAccount> {
    let blob = read_account_blob()?;
    let scalar = unlock_account_key(&blob, password).map_err(|e| eyre::eyre!("{}", e))?;
    let pubkey = pubkey_from_scalar(&scalar);
    let legacy_kid = kid_from_pubkey(&pubkey);
    let xwing_kid = kid_from_xwing_pubkey(
        &derive_xwing_account_public_key(&scalar)
            .map_err(|e| eyre::eyre!("Failed to derive X-Wing public key: {e}"))?,
    );
    Ok((scalar, pubkey, legacy_kid, xwing_kid))
}

fn generate_mnemonic() -> eyre::Result<String> {
    let mut entropy = [0u8; 32];
    getrandom::fill(&mut entropy)?;
    let mnemonic = Mnemonic::from_entropy(&entropy)?;
    Ok(mnemonic.to_string())
}

type KeyMaterial = (String, [u8; 32], [u8; 32], [u8; 32]);

fn mnemonic_to_scalar(phrase: &str) -> eyre::Result<KeyMaterial> {
    let mnemonic = Mnemonic::parse(phrase.trim())?;
    let seed = mnemonic.to_seed("");
    let scalar = derive_account_scalar(&seed);
    let pubkey = pubkey_from_scalar(&scalar);
    let xwing_pubkey = derive_xwing_account_public_key(&scalar)
        .map_err(|e| eyre::eyre!("Failed to derive X-Wing public key: {e}"))?;
    let kid = kid_from_xwing_pubkey(&xwing_pubkey);
    Ok((mnemonic.to_string(), scalar, pubkey, kid))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn prompt_new_password() -> eyre::Result<Zeroizing<String>> {
    let password = Zeroizing::new(rpassword::prompt_password(format!(
        "{} ",
        "Account password:".cyan().bold()
    ))?);
    let confirm =
        rpassword::prompt_password(format!("{} ", "Confirm account password:".cyan().bold()))?;
    if password.as_str() != confirm {
        eyre::bail!("{} Passwords do not match.", "Error:".red().bold());
    }
    Ok(password)
}

fn bar_template(main: &str, remainder: &str) -> indicatif::ProgressStyle {
    indicatif::ProgressStyle::with_template(&format!(
        "{{spinner:.cyan}} [{{bar:32.{main}}}] {{percent}}% {{msg}} {remainder}"
    ))
    .expect("valid progress bar template")
    .tick_strings(&["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"])
    .progress_chars("━╾─")
}

fn make_pb(len: u64, main: &str, remainder: &str) -> indicatif::ProgressBar {
    let pb = indicatif::ProgressBar::new(len);
    pb.set_style(bar_template(main, remainder));
    pb.enable_steady_tick(Duration::from_millis(80));
    pb
}

fn print_profile(label: &str, profile: &AccountProfileResponse) {
    println!("{}", label.cyan().bold());
    println!("  Name:   {}", profile.name);
    println!("  Kid:    0x{}", hex(&profile.kid_prefix));
    println!("  Pubkey: 0x{}", hex(&profile.pubkey));
}

fn prompt_mnemonic() -> eyre::Result<Option<String>> {
    eprint!("{} ", "Seed phrase (24 words):".cyan());
    io::stdout().flush()?;
    let mut phrase = String::new();
    io::stdin().read_line(&mut phrase)?;
    let phrase = phrase.trim().to_string();
    if phrase.is_empty() {
        Ok(None)
    } else {
        Ok(Some(phrase))
    }
}

/// Register a new account from a generated or imported seed phrase. Derives
/// the X25519 key, locks it in `~/.config/mitsuzo/account.enc` (same blob
/// format as the browser), and POSTs the public profile to the server.
async fn register_account(
    client: &Client,
    base_url: &str,
    name: &str,
    phrase: Option<String>,
) -> eyre::Result<()> {
    let (normalized, scalar, pubkey, kid) = match phrase {
        Some(phrase) => mnemonic_to_scalar(&phrase)?,
        None => {
            let mnemonic = generate_mnemonic()?;
            eprintln!(
                "{}",
                "Your one-time backup seed phrase — write it down, it is the only way to recover this account:"
                    .yellow()
                    .bold()
            );
            eprintln!("{}", mnemonic.yellow().bold());
            eprint!("{} ", "Press Enter after you have backed it up.".cyan());
            io::stdout().flush()?;
            io::stdin().read_line(&mut String::new())?;
            mnemonic_to_scalar(&mnemonic)?
        }
    };
    let _ = normalized;
    let password = prompt_new_password()?;
    let blob = lock_account_key(&scalar, &password)
        .map_err(|e| eyre::eyre!("Failed to lock account key: {}", e))?;
    write_account_blob(&blob)?;

    let request = RegisterAccountRequest {
        kid,
        pubkey,
        xwing_pubkey: derive_xwing_account_public_key(&scalar)
            .map_err(|e| eyre::eyre!("Failed to derive X-Wing public key: {e}"))?,
        name: name.to_string(),
    };
    let resp = client
        .post(format!("{}/api/account", base_url))
        .body(bitcode::encode(&request))
        .send()
        .await?;
    if resp.status().is_success() {
        let needs_registration_proof = resp.status() == StatusCode::ACCEPTED;
        let profile: AccountProfileResponse = bitcode::decode(&resp.bytes().await?)?;
        if needs_registration_proof {
            if !verify_xwing_registration(client, base_url, &scalar, &kid).await? {
                eyre::bail!(
                    "The server accepted the pending account but did not issue a registration challenge"
                );
            }
        } else {
            confirm_xwing_key(client, base_url, &scalar, &kid, &request.xwing_pubkey).await?;
        }
        print_profile("Registered account:", &profile);
    } else if resp.status() == reqwest::StatusCode::CONFLICT {
        eprintln!(
            "{} An account with this key already exists — use `mitsuzo account login` instead.",
            "Error:".red().bold()
        );
    } else {
        eprintln!(
            "{} Failed to register account: {}",
            "Error:".red().bold(),
            resp.status()
        );
    }
    Ok(())
}

async fn verify_xwing_registration(
    client: &Client,
    base_url: &str,
    scalar: &[u8; 32],
    kid: &[u8; 32],
) -> eyre::Result<bool> {
    let url = format!("{}/api/account/{}/registration", base_url, hex(kid));
    let response = client.get(&url).send().await?;
    // Older servers can serve their browser app for this unknown GET route.
    if response.status() == StatusCode::NOT_FOUND
        || (response.status().is_success()
            && response
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                .is_some_and(|value| {
                    value
                        .split(';')
                        .next()
                        .is_some_and(|kind| kind.trim().eq_ignore_ascii_case("text/html"))
                }))
    {
        return Ok(false);
    }
    let registration: AccountRegistrationChallenge =
        bitcode::decode(&response.error_for_status()?.bytes().await?)?;
    let challenge = registration.challenge;
    let challenge_response = open_challenge(
        scalar,
        &challenge.ephemeral_pub,
        &challenge.nonce,
        &challenge.sealed,
    )
    .map_err(|e| eyre::eyre!("Failed to solve account challenge: {}", e))?;
    let xwing_response = decapsulate_xwing_account(scalar, &registration.xwing_ciphertext)
        .map_err(|e| eyre::eyre!("Failed to solve X-Wing challenge: {e}"))?;
    let request = AccountRegistrationProof {
        public_key: derive_xwing_account_public_key(scalar)
            .map_err(|e| eyre::eyre!("Failed to derive X-Wing key: {}", e))?,
        challenge_response,
        xwing_response,
    };
    let response = client
        .post(url)
        .body(bitcode::encode(&request))
        .send()
        .await?
        .error_for_status()?;
    let confirmation: AccountXWingKeyResponse = bitcode::decode(&response.bytes().await?)?;
    if confirmation.public_key != request.public_key {
        eyre::bail!("The server confirmed a different X-Wing public key");
    }
    Ok(true)
}

async fn confirm_xwing_key(
    client: &Client,
    base_url: &str,
    scalar: &[u8; 32],
    kid: &[u8; 32],
    public_key: &[u8],
) -> eyre::Result<()> {
    let request = AccountXWingKeyRequest {
        public_key: public_key.to_vec(),
        challenge_response: solve_login_challenge(client, base_url, scalar, kid).await?,
    };
    let response = client
        .post(format!("{}/api/account/{}/xwing", base_url, hex(kid)))
        .body(bitcode::encode(&request))
        .send()
        .await?
        .error_for_status()?;
    let confirmation: AccountXWingKeyResponse = bitcode::decode(&response.bytes().await?)?;
    if confirmation.public_key.as_slice() != public_key {
        eyre::bail!("The server confirmed a different X-Wing public key");
    }
    Ok(())
}

async fn fetch_xwing_key(client: &Client, base_url: &str, kid: &[u8; 32]) -> eyre::Result<Vec<u8>> {
    let response = client
        .get(format!("{}/api/account/{}/xwing", base_url, hex(kid)))
        .send()
        .await?
        .error_for_status()
        .map_err(|error| {
            if error.status() == Some(reqwest::StatusCode::NOT_FOUND) {
                eyre::eyre!("This recipient has a legacy account id. Ask them to sign in and create an X-Wing account before sending them a paste.")
            } else {
                eyre::Report::from(error)
            }
        })?;
    let decoded: AccountXWingKeyResponse = bitcode::decode(&response.bytes().await?)?;
    if kid_from_xwing_pubkey(&decoded.public_key) != *kid {
        eyre::bail!("Recipient X-Wing key does not match its account ID");
    }
    Ok(decoded.public_key)
}

/// Unlock the local account blob and fetch/print the public profile.
async fn login_account(client: &Client, base_url: &str) -> eyre::Result<()> {
    let password = Zeroizing::new(rpassword::prompt_password(format!(
        "{} ",
        "Account password:".cyan().bold()
    ))?);
    let (scalar, pubkey, legacy_kid, xwing_kid) =
        unlock_account(&password).map_err(|e| eyre::eyre!("{} {}", "Error:".red().bold(), e))?;
    let profile_url = format!("{}/api/account/{}", base_url, hex(&xwing_kid));
    let mut resp = client.get(&profile_url).send().await?;
    if resp.status() == StatusCode::NOT_FOUND
        && verify_xwing_registration(client, base_url, &scalar, &xwing_kid).await?
    {
        resp = client.get(&profile_url).send().await?;
    }
    if resp.status().is_success() {
        let profile: AccountProfileResponse = bitcode::decode(&resp.bytes().await?)?;
        prove_account_login(client, base_url, &scalar, &xwing_kid).await?;
        print_profile("Logged in as:", &profile);
    } else {
        let legacy = client
            .get(format!("{}/api/account/{}", base_url, hex(&legacy_kid)))
            .send()
            .await?;
        if !legacy.status().is_success() {
            eprintln!(
                "{} No X-Wing or legacy account found (HTTP {}).",
                "Error:".red().bold(),
                legacy.status()
            );
            return Ok(());
        }
        let profile: AccountProfileResponse = bitcode::decode(&legacy.bytes().await?)?;
        if profile.pubkey != pubkey {
            eyre::bail!("The legacy account public key does not match the local key.");
        }
        prove_account_login(client, base_url, &scalar, &legacy_kid).await?;
        eprintln!(
            "{} Legacy account authenticated. Its X25519 id cannot receive new recipient pastes. Enter its seed phrase to create the X-Wing account with a new X-Wing id; leave it blank to keep using the legacy account.",
            "Migration required:".yellow().bold()
        );
        if let Some(phrase) = prompt_mnemonic()? {
            let (_, _, recovered_pubkey, _) = mnemonic_to_scalar(&phrase)?;
            if recovered_pubkey != pubkey {
                eyre::bail!("That seed phrase does not belong to this legacy account.");
            }
            register_account(client, base_url, &profile.name, Some(phrase)).await?;
        } else {
            eprintln!(
                "Create a separate X-Wing account with `mitsuzo account register --name <name>`, or recover this account later with `mitsuzo account import --name {}`.",
                profile.name
            );
        }
    }
    Ok(())
}

async fn solve_login_challenge(
    client: &Client,
    base_url: &str,
    scalar: &[u8; 32],
    kid: &[u8; 32],
) -> eyre::Result<[u8; 32]> {
    let challenge: ChallengeResponse = bitcode::decode(
        &client
            .get(format!("{}/api/account/{}/challenge", base_url, hex(kid)))
            .send()
            .await?
            .error_for_status()?
            .bytes()
            .await?,
    )?;
    open_challenge(
        scalar,
        &challenge.ephemeral_pub,
        &challenge.nonce,
        &challenge.sealed,
    )
    .map_err(|e| eyre::eyre!("Failed to solve account challenge: {e}"))
}

async fn prove_account_login(
    client: &Client,
    base_url: &str,
    scalar: &[u8; 32],
    kid: &[u8; 32],
) -> eyre::Result<()> {
    let response = solve_login_challenge(client, base_url, scalar, kid).await?;
    let proof = format!(
        "{}:{}",
        hex(kid),
        base64::engine::general_purpose::STANDARD.encode(response)
    );
    client
        .get(format!("{}/api/account/{}/inbox", base_url, hex(kid)))
        .header("X-Account-Proof", proof)
        .send()
        .await?
        .error_for_status()?;
    Ok(())
}

/// Fetch a recipient-mode paste by proving ownership of the local account.
/// The server issues a single-use challenge and returns it on the challenge
/// endpoint; we solve it and present `X-Account-Proof` on `/data`. The
/// challenge is single-use, so the body is fetched in one request rather than
/// parallel ranges.
async fn account_paste_get(
    client: &Client,
    base_url: &str,
    id: &str,
    output: &Option<String>,
    recipient: Option<&PasteRecipientInfo>,
) -> eyre::Result<()> {
    let recipient_kid = recipient.map(|info| info.kid);
    let password = Zeroizing::new(rpassword::prompt_password(format!(
        "{} ",
        "Account password:".cyan().bold()
    ))?);
    let (scalar, _pubkey, legacy_kid, xwing_kid) = unlock_account(&password)?;

    // The salt probe already told us who this paste belongs to — check it
    // before issuing any challenge, so a wrong account produces a clear
    // message instead of an opaque AEAD failure.
    if let Some(info) = recipient
        && info.kid != legacy_kid
        && info.kid != xwing_kid
    {
        let name = info.name.as_deref().unwrap_or("an unknown account");
        eprintln!(
            "{} This paste is encrypted to {} (0x{}). Your account is 0x{} — you are not the recipient.",
            "Error:".red().bold(),
            name,
            hex(&info.kid_prefix),
            hex(&xwing_kid[..20]),
        );
        return Ok(());
    }

    let data_url = format!("{}/api/paste/{}/data", base_url, id);

    // Round 1: fetch a single-use challenge sealed to the paste's stored
    // recipient public key, then present the solved proof on /data directly.
    let challenge_resp = client
        .get(format!("{}/api/paste/{}/challenge", base_url, id))
        .send()
        .await?;
    let status = challenge_resp.status();
    let body = challenge_resp.bytes().await?;
    if !status.is_success() {
        eprintln!(
            "{} Failed to fetch challenge: {}",
            "Error:".red().bold(),
            status
        );
        return Ok(());
    }
    let challenge: RecipientAuthChallenge = match bitcode::decode(&body) {
        Ok(c) => c,
        Err(_) => {
            eprintln!("{} Invalid challenge body.", "Error:".red().bold());
            return Ok(());
        }
    };

    let response_nonce = match open_challenge(
        &scalar,
        &challenge.challenge.ephemeral_pub,
        &challenge.challenge.nonce,
        &challenge.challenge.sealed,
    ) {
        Ok(nonce) => nonce,
        Err(_) => {
            eprintln!(
                "{} Failed to solve the account challenge — wrong account password?",
                "Error:".red().bold()
            );
            return Ok(());
        }
    };
    let proof_kid = recipient_kid.unwrap_or(xwing_kid);
    let proof = format!(
        "{}:{}",
        hex(&proof_kid[..20]),
        base64::engine::general_purpose::STANDARD.encode(response_nonce)
    );

    // Round 2: full-body request with the proof.
    let data_resp = client
        .get(&data_url)
        .header("X-Account-Proof", proof)
        .send()
        .await?;
    if !data_resp.status().is_success() {
        eprintln!(
            "{} Failed to fetch paste: {}",
            "Error:".red().bold(),
            data_resp.status()
        );
        return Ok(());
    }
    let body = data_resp.bytes().await?;
    let (frame_header, xnonce, xwing_ciphertext, ciphertext, blake3_integrity) =
        split_paste_frame_with_nonce(&body)
            .map_err(|e| eyre::eyre!("Invalid paste frame: {}", e))?;
    let Some(envelope) = frame_header.recipient.clone() else {
        eprintln!("{} Missing recipient envelope.", "Error:".red().bold());
        return Ok(());
    };
    let ek_result = if let Some(kem_ciphertext) = xwing_ciphertext {
        if recipient_kid == Some(xwing_kid) {
            open_content_key_for_xwing_account(
                &scalar,
                &kem_ciphertext,
                &envelope.nonce,
                &envelope.sealed_cek,
            )
        } else {
            open_content_key_for_legacy_xwing(
                &scalar,
                &kem_ciphertext,
                &envelope.nonce,
                &envelope.sealed_cek,
            )
        }
    } else {
        open_content_key_for_recipient(
            &scalar,
            &envelope.ephemeral_pub,
            &envelope.nonce,
            &envelope.sealed_cek,
        )
    };
    let ek = match ek_result {
        Ok(key) => key,
        Err(e) => {
            eprintln!(
                "{} Failed to open content key: {}",
                "Error:".red().bold(),
                e
            );
            return Ok(());
        }
    };

    eprintln!(
        "{} {:.2} plain · {} chunks · {:.2} encrypted",
        "Size:".bright_black(),
        indicatif::HumanBytes(frame_header.total_size),
        frame_header.total_chunks,
        indicatif::HumanBytes(
            (get_ciphertext_size(frame_header.total_size as usize) as u64).saturating_add(
                if blake3_integrity {
                    BLAKE3_COMMITMENT_CIPHERTEXT_LEN as u64
                } else {
                    0
                }
            ),
        ),
    );

    finish_decrypt(
        client,
        base_url,
        id,
        (&frame_header, xnonce, blake3_integrity),
        ek,
        ciphertext.to_vec(),
        output,
    )
    .await
}

fn write_new_output_file(path: &std::path::Path, data: &[u8]) -> eyre::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::AlreadyExists {
            eyre::eyre!(
                "Refusing to overwrite existing file '{}'; choose another --output path",
                path.display()
            )
        } else {
            eyre::eyre!("Failed to create '{}': {}", path.display(), error)
        }
    })?;
    file.write_all(data)?;
    file.sync_all()?;
    Ok(())
}

/// Authenticate and decrypt the full paste, write it, then acknowledge the burn.
async fn finish_decrypt(
    client: &Client,
    base_url: &str,
    id: &str,
    (meta, xnonce, blake3_integrity): (&mitsuzo_types::GetPasteHeader, Option<[u8; 24]>, bool),
    mut ek: [u8; 32],
    encrypted: Vec<u8>,
    output: &Option<String>,
) -> eyre::Result<()> {
    if !blake3_integrity {
        eprintln!(
            "{} This legacy paste has no authenticated EOF commitment; trailing truncation may not be detectable.",
            "Security notice:".yellow().bold()
        );
    }
    let receipt = meta.burn_after_read.then(|| compute_burn_receipt(&ek));

    let done = Arc::new(AtomicU32::new(0));
    let failed = std::sync::atomic::AtomicBool::new(false);
    let mut expected_plaintext_hash = None;
    let encrypted_data_len = if blake3_integrity {
        if meta.id != id {
            eyre::bail!("Paste ID in the authenticated frame does not match the requested ID");
        }
        let commitment_start = encrypted
            .len()
            .checked_sub(BLAKE3_COMMITMENT_CIPHERTEXT_LEN)
            .ok_or_else(|| eyre::eyre!("Missing authenticated file commitment"))?;
        let metadata = blake3_metadata_binding(
            &meta.id,
            &meta.data_type,
            &meta.filename,
            &meta.content_type,
            meta.total_chunks,
            meta.total_size,
            meta.allow_download,
            meta.burn_after_read,
        );
        expected_plaintext_hash = Some(match xnonce {
            Some(nonce) => verify_blake3_commitment(
                ContentCipherKind::XChaCha20Poly1305,
                &ek,
                &nonce,
                &encrypted[commitment_start..],
                Blake3CommitmentContext {
                    paste_id: id,
                    total_chunks: meta.total_chunks,
                    plaintext_len: meta.total_size,
                    metadata: &metadata,
                },
            )
            .map_err(|e| eyre::eyre!("File integrity verification failed: {e}"))?,
            None => verify_blake3_commitment(
                ContentCipherKind::ChaCha20Poly1305,
                &ek,
                &meta.nonce,
                &encrypted[commitment_start..],
                Blake3CommitmentContext {
                    paste_id: id,
                    total_chunks: meta.total_chunks,
                    plaintext_len: meta.total_size,
                    metadata: &metadata,
                },
            )
            .map_err(|e| eyre::eyre!("File integrity verification failed: {e}"))?,
        });
        commitment_start
    } else {
        encrypted.len()
    };
    let total = meta.total_chunks;
    let pb = make_pb(total as u64, "magenta/yellow", "");

    // Collect each thread's decrypted region keyed by region index; threads
    // finish in arbitrary order, so appending directly would jumble output.
    type Region = (usize, Vec<u8>);
    let results: Arc<std::sync::Mutex<Vec<Region>>> = Arc::new(std::sync::Mutex::new(
        Vec::with_capacity((total as usize) + 1),
    ));

    std::thread::scope(|s| {
        let n = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4);
        let cpt = (total as usize).div_ceil(n);

        for t in 0..n {
            let sc = t * cpt;
            let ec = std::cmp::min(sc + cpt, total as usize);
            if sc >= ec {
                continue;
            }
            let k = ek;
            let nonce = meta.nonce;
            let enc = &encrypted[..encrypted_data_len];
            let failed = &failed;
            let results = &results;
            let done = &done;
            let pb = &pb;

            s.spawn(move || {
                let mut local = Vec::new();
                for i in sc..ec {
                    let (a, b) = get_chunk_bounds(total, i as u32, enc.len());
                    let result = match xnonce {
                        Some(nonce) => ContentCipherKind::XChaCha20Poly1305.decrypt_chunk(
                            &k,
                            &nonce,
                            i as u32,
                            &enc[a..b],
                            &mut local,
                        ),
                        None => ContentCipherKind::ChaCha20Poly1305.decrypt_chunk(
                            &k,
                            &nonce,
                            i as u32,
                            &enc[a..b],
                            &mut local,
                        ),
                    };
                    if result.is_err() {
                        failed.store(true, Ordering::Relaxed);
                        return;
                    }
                    let prev = done.fetch_add(1, Ordering::Relaxed) as u64;
                    if prev.is_multiple_of(4) || prev + 1 == total as u64 {
                        pb.set_position(prev + 1);
                        pb.set_message(indicatif::HumanBytes(local.len() as u64).to_string());
                    }
                }
                // Store by region index: threads finish in arbitrary order, so
                // appending directly would jumble the plaintext.
                let mut r = results.lock().expect("decrypt results mutex poisoned");
                r.push((t, local));
            });
        }
    });

    ek.zeroize();
    pb.finish_and_clear();
    if failed.load(Ordering::Relaxed) {
        eyre::bail!("Failed to authenticate paste content");
    }

    let mut results = Arc::try_unwrap(results)
        .expect("decrypt worker threads should release results")
        .into_inner()
        .expect("decrypt results mutex poisoned");
    results.sort_by_key(|(t, _)| *t);
    let mut decrypted: Vec<u8> = results.into_iter().flat_map(|(_, buf)| buf).collect();
    if let Some(expected) = expected_plaintext_hash {
        let mut hasher = Blake3Hasher::new();
        for chunk in decrypted.chunks(CHUNK_SIZE) {
            if let Err(error) = hasher.absorb(chunk) {
                decrypted.zeroize();
                return Err(eyre::eyre!("BLAKE3 hashing failed: {error}"));
            }
        }
        let mut actual = [0u8; 32];
        if let Err(error) = hasher.squeeze(&mut actual) {
            decrypted.zeroize();
            return Err(eyre::eyre!("BLAKE3 hashing failed: {error}"));
        }
        if actual != expected {
            decrypted.zeroize();
            eyre::bail!("Decrypted content does not match its BLAKE3 commitment");
        }
    }

    deliver_paste(
        || write_paste_output(id, meta, output.as_deref(), &decrypted),
        || async {
            if let Some(receipt) = receipt {
                let burn_resp = client
                    .post(format!("{}/api/paste/{}/burn", base_url, id))
                    .body(receipt.to_vec())
                    .send()
                    .await?;
                match burn_resp.status() {
                    s if s.is_success() => {
                        eprintln!("{} Paste burned after reading", "✓".green().bold());
                    }
                    reqwest::StatusCode::GONE | reqwest::StatusCode::NOT_FOUND => {}
                    status => eyre::bail!(
                        "Output written, but paste deletion was not confirmed (HTTP {status})"
                    ),
                }
            }

            Ok(())
        },
    )
    .await
}

async fn deliver_paste(
    write: impl FnOnce() -> eyre::Result<()>,
    acknowledge: impl AsyncFnOnce() -> eyre::Result<()>,
) -> eyre::Result<()> {
    write()?;
    acknowledge().await
}

fn write_paste_output(
    id: &str,
    meta: &mitsuzo_types::GetPasteHeader,
    output: Option<&str>,
    decrypted: &[u8],
) -> eyre::Result<()> {
    if let Some(output_path) = output {
        if output_path == "-" {
            let mut stdout = io::stdout().lock();
            stdout.write_all(decrypted)?;
            stdout.flush()?;
        } else {
            write_new_output_file(Path::new(output_path), decrypted)?;
            println!(
                "{} Saved to {} ({:.2})",
                "✓".green().bold(),
                output_path.yellow(),
                indicatif::HumanBytes(decrypted.len() as u64)
            );
        }
    } else {
        match &meta.data_type {
            DataType::File => {
                if let Some(fname) = &meta.filename {
                    let safe = PathBuf::from(&fname)
                        .file_name()
                        .and_then(|n| n.to_str())
                        .map(String::from)
                        .unwrap_or_else(|| format!("paste_{}", id));
                    write_new_output_file(Path::new(&safe), decrypted)?;
                    println!(
                        "{} Saved to {} ({:.2})",
                        "✓".green().bold(),
                        safe.yellow(),
                        indicatif::HumanBytes(decrypted.len() as u64)
                    );
                } else {
                    let mut stdout = io::stdout().lock();
                    stdout.write_all(decrypted)?;
                    stdout.flush()?;
                }
            }
            DataType::Text => {
                let mut stdout = io::stdout().lock();
                stdout.write_all(decrypted)?;
                stdout.flush()?;
            }
        }
    }
    Ok(())
}

#[tokio::main]
async fn main() -> eyre::Result<()> {
    color_eyre::install()?;
    let cli = Cli::parse();
    if let Commands::Config { action } = &cli.command {
        return handle_config_command(action);
    }
    if let Commands::Benchmark {
        size_mib,
        chunk_size_kib,
        cipher,
        threads,
    } = &cli.command
    {
        let ciphers: Vec<ContentCipherKind> = match cipher {
            Some(ContentCipher::Chacha) => vec![ContentCipherKind::ChaCha20Poly1305],
            Some(ContentCipher::Xchacha) => vec![ContentCipherKind::XChaCha20Poly1305],
            None => vec![
                ContentCipherKind::ChaCha20Poly1305,
                ContentCipherKind::XChaCha20Poly1305,
            ],
        };
        return benchmark::run(*size_mib, *chunk_size_kib, *threads, &ciphers);
    }
    let config = load_config()?;
    let client = Client::builder()
        .timeout(Duration::from_secs(300))
        .build()?;

    let base_url = cli
        .base_url
        .or_else(|| std::env::var("MITSUZO_BASE_URL").ok())
        .or_else(|| config.and_then(|(_, config)| config.base_url))
        .unwrap_or_else(|| DEFAULT_BASE_URL.to_string());

    match &cli.command {
        Commands::Create {
            cipher,
            file,
            try_count,
            ttl,
            burn_after_read,
            to,
        } => {
            // Recipient mode: resolve the target account's public key first.
            let recipient_profile = if let Some(to) = &to {
                let resp = client
                    .get(format!("{}/api/account/{}", base_url, to))
                    .send()
                    .await?;
                if !resp.status().is_success() {
                    eyre::bail!(
                        "{} Failed to look up account {}: HTTP {}",
                        "Error:".red().bold(),
                        to,
                        resp.status()
                    );
                }
                let profile: AccountProfileResponse = bitcode::decode(&resp.bytes().await?)?;
                if !account_id_matches_query(to, &profile.kid) {
                    eyre::bail!("Server account profile does not match the requested recipient ID");
                }
                let xwing_public_key = fetch_xwing_key(&client, &base_url, &profile.kid).await?;
                eprintln!(
                    "{} Encrypting to account {} (0x{})",
                    "Recipient:".cyan().bold(),
                    profile.name,
                    hex(&profile.kid_prefix)
                );
                Some((profile, xwing_public_key))
            } else {
                None
            };

            let password = if recipient_profile.is_none() {
                Some(Zeroizing::new(rpassword::prompt_password(format!(
                    "{} ",
                    "Enter password:".cyan().bold()
                ))?))
            } else {
                None
            };
            if let Some(password) = &password {
                let password_confirm = Zeroizing::new(rpassword::prompt_password(format!(
                    "{} ",
                    "Confirm password:".cyan().bold()
                ))?);
                if password.as_str() != password_confirm.as_str() {
                    eprintln!("{} Passwords do not match.", "Error:".red().bold());
                    return Ok(());
                }
            }

            let (content, data_type, filename) = match file.as_deref() {
                None | Some("-") => {
                    let mut buffer = Vec::new();
                    io::stdin().read_to_end(&mut buffer)?;
                    (buffer, DataType::Text, None)
                }
                Some(file_path) => {
                    let data = std::fs::read(file_path)?;
                    (
                        data,
                        DataType::File,
                        PathBuf::from(file_path)
                            .file_name()
                            .and_then(|s| s.to_str())
                            .map(String::from),
                    )
                }
            };

            let total_enc_chunks = if content.is_empty() {
                1
            } else {
                content.len().div_ceil(CHUNK_SIZE) as u32
            };

            eprintln!(
                "{} {:.2} {} · {} encryption chunks",
                "Input:".bright_black(),
                indicatif::HumanBytes(content.len() as u64),
                if data_type == DataType::Text {
                    "(text)"
                } else {
                    "(file)"
                },
                total_enc_chunks
            );

            let content_key = Zeroizing::new(
                generate_content_key().map_err(|e| eyre::eyre!("Key generation failed: {}", e))?,
            );

            let recipient = recipient_profile.as_ref();
            let (
                salt,
                nonce,
                password_hash,
                key_envelope,
                envelope,
                recipient_pub,
                xwing_ciphertext,
                _xwing_shared_secret,
            ) = if let Some((profile, xwing_public_key)) = recipient {
                // Recipient mode: encapsulate the CEK with the recipient's X-Wing key.
                let mut base_nonce = [0u8; 12];
                getrandom::fill(&mut base_nonce)?;
                let (shared_secret, kem_ciphertext, env_nonce, sealed_cek) =
                    seal_content_key_for_xwing(xwing_public_key, &content_key)
                        .map_err(|e| eyre::eyre!("Failed to seal content key: {}", e))?;
                let envelope = RecipientEnvelope {
                    recipient_kid: profile.kid,
                    ephemeral_pub: [0; 32],
                    nonce: env_nonce,
                    sealed_cek,
                };
                (
                    None,
                    base_nonce,
                    None,
                    None,
                    Some(envelope),
                    Some(profile.pubkey),
                    Some(kem_ciphertext),
                    Some(shared_secret),
                )
            } else {
                let setup =
                    encrypt_setup(password.as_ref().map_or("", |p| p.as_str()), &content_key)
                        .map_err(|e| eyre::eyre!("Encryption setup failed: {}", e))?;
                let key_envelope = KeyEnvelope {
                    wrap_nonce: setup.wrap_nonce,
                    wrapped_key: setup.wrapped_key,
                };
                (
                    Some(setup.salt),
                    setup.base_nonce,
                    Some(setup.password_hash),
                    Some(key_envelope),
                    None,
                    None,
                    None,
                    None,
                )
            };

            let mut header = CreatePasteHeader {
                nonce,
                salt,
                password_hash,
                key: key_envelope,
                try_count: if envelope.is_some() {
                    None
                } else {
                    Some(*try_count)
                },
                ttl_seconds: Some(*ttl),
                data_type,
                filename,
                content_type: None,
                total_chunks: total_enc_chunks,
                allow_download: true,
                burn_after_read: *burn_after_read,
                burn_receipt_hash: [0u8; 32],
                recipient: envelope,
                recipient_pub,
            };

            if *burn_after_read {
                header.burn_receipt_hash = compute_burn_receipt(&content_key);
            }

            let xnonce = if matches!(cipher, ContentCipher::Xchacha) {
                let mut nonce = [0; 24];
                getrandom::fill(&mut nonce)?;
                Some(nonce)
            } else {
                None
            };
            let header_bytes = encode_blake3_create(&Blake3CreatePasteRequest {
                header: header.clone(),
                xwing_ciphertext,
                xchacha_nonce: xnonce,
            });

            let pb = make_pb(total_enc_chunks as u64, "blue", "");
            let done = Arc::new(std::sync::atomic::AtomicU32::new(0));
            let results = Arc::new(std::sync::Mutex::new(Vec::new()));
            let encrypt_failed = std::sync::atomic::AtomicBool::new(false);

            std::thread::scope(|s| {
                let n = std::thread::available_parallelism()
                    .map(|n| n.get())
                    .unwrap_or(4);
                let cpt = (total_enc_chunks as usize).div_ceil(n);

                for t in 0..n {
                    let sc = t * cpt;
                    let ec = std::cmp::min(sc + cpt, total_enc_chunks as usize);
                    if sc >= ec {
                        continue;
                    }
                    let k = *content_key;
                    let nce = nonce;
                    let data = &content;
                    let done = &done;
                    let pb = &pb;
                    let results = &results;
                    let encrypt_failed = &encrypt_failed;

                    s.spawn(move || {
                        let mut local = Vec::new();
                        for i in sc..ec {
                            let start = i * CHUNK_SIZE;
                            let end = std::cmp::min(start + CHUNK_SIZE, data.len());
                            let result = match xnonce {
                                Some(nonce) => ContentCipherKind::XChaCha20Poly1305.encrypt_chunk(
                                    &k,
                                    &nonce,
                                    i as u32,
                                    &data[start..end],
                                    &mut local,
                                ),
                                None => ContentCipherKind::ChaCha20Poly1305.encrypt_chunk(
                                    &k,
                                    &nce,
                                    i as u32,
                                    &data[start..end],
                                    &mut local,
                                ),
                            };
                            if result.is_err() {
                                encrypt_failed.store(true, Ordering::Relaxed);
                                return;
                            }
                            let prev = done.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            pb.set_position(prev as u64 + 1);
                            pb.set_message(indicatif::HumanBytes(local.len() as u64).to_string());
                        }
                        results
                            .lock()
                            .expect("encrypt results mutex poisoned")
                            .push((t, local));
                    });
                }
            });

            if encrypt_failed.load(Ordering::Relaxed) {
                eyre::bail!("Failed to encrypt paste content");
            }
            let mut results = Arc::try_unwrap(results)
                .expect("encrypt worker threads should release results")
                .into_inner()
                .expect("encrypt results mutex poisoned");
            results.sort_by_key(|(t, _)| *t);
            let mut ciphertext: Vec<u8> = results.into_iter().flat_map(|(_, buf)| buf).collect();
            pb.finish_and_clear();

            let init_response = client
                .post(format!(
                    "{}{}",
                    base_url,
                    if xnonce.is_some() {
                        "/api/paste/xchacha"
                    } else {
                        "/api/paste"
                    }
                ))
                .body(header_bytes)
                .send()
                .await?;

            if !init_response.status().is_success() {
                eprintln!(
                    "{} Failed to initialize paste: {}",
                    "Error:".red().bold(),
                    init_response.status()
                );
                return Ok(());
            }

            let init_status = init_response.status();
            let init_content_type = init_response
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("unknown")
                .to_string();
            let init_body = init_response.bytes().await?;
            let decoded: InitPasteResponse = bitcode::decode(&init_body).map_err(|e| {
                let preview = String::from_utf8_lossy(&init_body[..init_body.len().min(160)]);
                eyre::eyre!(
                    "Server returned an invalid paste-init response (HTTP {init_status}, content-type {init_content_type}); expected Mitsuzo's bitcode InitPasteResponse. Server/client protocol mismatch is likely. Response preview: {preview:?}. Decode error: {e}"
                )
            })?;
            let paste_id = decoded.id;
            let upload_token =
                base64::engine::general_purpose::STANDARD.encode(decoded.upload_token);

            let metadata = blake3_metadata_binding(
                &paste_id,
                &header.data_type,
                &header.filename,
                &header.content_type,
                header.total_chunks,
                content.len() as u64,
                header.allow_download,
                header.burn_after_read,
            );
            let plaintext_hash = mitsuzo_utils::blake3_digest(&content)
                .map_err(|e| eyre::eyre!("Failed to hash paste content: {e}"))?;
            let cipher_kind = if xnonce.is_some() {
                ContentCipherKind::XChaCha20Poly1305
            } else {
                ContentCipherKind::ChaCha20Poly1305
            };
            let content_nonce: &[u8] = xnonce.as_ref().map_or(nonce.as_slice(), |n| n.as_slice());
            encrypt_blake3_commitment(
                cipher_kind,
                &content_key,
                content_nonce,
                Blake3CommitmentContext {
                    paste_id: &paste_id,
                    total_chunks: header.total_chunks,
                    plaintext_len: content.len() as u64,
                    metadata: &metadata,
                },
                &plaintext_hash,
                &mut ciphertext,
            )
            .map_err(|e| eyre::eyre!("Failed to encrypt file commitment: {e}"))?;
            drop(content_key);

            let chunk_info = client
                .get(format!("{}/api/paste/{}/chunks", base_url, paste_id))
                .send()
                .await?;

            let start_chunk = if chunk_info.status().is_success() {
                if let Ok(body) = chunk_info.bytes().await {
                    bitcode::decode::<ChunkInfoResponse>(&body)
                        .map(|c| c.received)
                        .unwrap_or(0)
                } else {
                    0
                }
            } else {
                0
            };

            let total_up_chunks = ciphertext.len().div_ceil(UPLOAD_CHUNK_SIZE);

            let pb = make_pb(total_up_chunks as u64, "cyan/blue", "({pos}/{len} chunks)");
            pb.set_position(start_chunk as u64);

            let sem = Arc::new(Semaphore::new(PARALLELISM));
            let client = Arc::new(client);
            let pb = Arc::new(pb);
            let url = format!("{}/api/paste/{}/chunk", base_url, paste_id);
            let ct = Arc::new(ciphertext);
            let upload_token = Arc::new(upload_token);

            let failed = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let mut handles = Vec::new();
            for i in start_chunk..total_up_chunks as u32 {
                let permit = sem.clone().acquire_owned().await?;
                let client = client.clone();
                let pb = pb.clone();
                let url = url.clone();
                let ct = ct.clone();
                let failed = failed.clone();
                let upload_token = upload_token.clone();

                handles.push(tokio::spawn(async move {
                    let cs = i as usize * UPLOAD_CHUNK_SIZE;
                    let ce = std::cmp::min(cs + UPLOAD_CHUNK_SIZE, ct.len());
                    let data = ct[cs..ce].to_vec();
                    for retry in 0..3 {
                        let resp = client
                            .put(format!("{}/{}", url, i))
                            .header("X-Upload-Token", upload_token.as_str())
                            .body(data.clone())
                            .send()
                            .await;
                        match resp {
                            Ok(r) if r.status().is_success() => {
                                pb.inc(1);
                                pb.set_message(indicatif::HumanBytes((ce - cs) as u64).to_string());
                                break;
                            }
                            _ if retry < 2 => {
                                tokio::time::sleep(Duration::from_secs(1 << retry)).await;
                            }
                            _ => {
                                failed.store(true, std::sync::atomic::Ordering::Relaxed);
                                pb.println(format!(
                                    "{} Chunk {} failed after 3 retries",
                                    "Error:".red().bold(),
                                    i
                                ));
                            }
                        }
                    }
                    drop(permit);
                }));
            }

            for h in handles {
                let _ = h.await;
            }
            pb.finish_and_clear();

            if failed.load(std::sync::atomic::Ordering::Relaxed) {
                eprintln!(
                    "{} Upload incomplete — some chunks failed.",
                    "Error:".red().bold()
                );
                return Ok(());
            }

            let complete = client
                .post(format!("{}/api/paste/{}/complete", base_url, paste_id))
                .header("X-Upload-Token", upload_token.as_str())
                .body(Vec::new())
                .send()
                .await?;

            if complete.status().is_success() {
                println!(
                    "{} Paste created with ID: {}",
                    "✓".green().bold(),
                    paste_id.yellow().bold()
                );
            } else {
                eprintln!("{} Failed to complete paste", "Error:".red().bold());
            }
        }
        Commands::Get { id, output } => {
            let salt_resp = client
                .get(format!("{}/api/paste/{}/salt", base_url, id))
                .send()
                .await?;

            if !salt_resp.status().is_success() {
                eprintln!(
                    "{} Failed to get paste metadata: {}",
                    "Error:".red().bold(),
                    salt_resp.status()
                );
                return Ok(());
            }

            let salt_body = salt_resp.bytes().await?;
            let salt_info = bitcode::decode::<GetSaltResponse>(&salt_body)?;

            // `mode: Recipient` ⇒ the paste is sealed to a user account
            // instead of a password: prove ownership via the account
            // challenge flow.
            if salt_info.mode == PasteAuthMode::Recipient {
                return account_paste_get(
                    &client,
                    &base_url,
                    id,
                    output,
                    salt_info.recipient.as_ref(),
                )
                .await;
            }
            let Some(salt_bytes) = salt_info.salt else {
                eprintln!(
                    "{} Paste metadata is missing the password salt.",
                    "Error:".red().bold()
                );
                return Ok(());
            };

            let password = Zeroizing::new(rpassword::prompt_password(format!(
                "{} ",
                "Enter password:".cyan().bold()
            ))?);

            let (derived_key, mut vk) = derive_keys(&password, &salt_bytes)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            let mut ph = compute_password_hash(&vk, &salt_bytes);
            let auth = base64::engine::general_purpose::STANDARD.encode(ph);
            ph.zeroize();
            vk.zeroize();

            let data_url = format!("{}/api/paste/{}/data", base_url, id);

            // All metadata rides in the authenticated blob frame. A tiny range
            // request fetches it (nonce, chunks, filename, wrapped key) without
            // downloading the whole ciphertext.
            let meta_resp = client
                .get(&data_url)
                .header("X-Password-Hash", &auth)
                .header("Range", "bytes=0-0")
                .send()
                .await?;
            if !meta_resp.status().is_success() {
                eprintln!(
                    "{} {}",
                    "Error:".red().bold(),
                    if meta_resp.status() == reqwest::StatusCode::UNAUTHORIZED {
                        "Wrong password."
                    } else {
                        "Failed to fetch paste."
                    }
                );
                return Ok(());
            }
            let download_token = meta_resp
                .headers()
                .get(mitsuzo_types::DOWNLOAD_TOKEN_HEADER)
                .cloned();
            let meta_body = meta_resp.bytes().await?;
            let (meta, xnonce, _, _, blake3_integrity) =
                split_paste_frame_with_nonce(&meta_body)
                    .map_err(|e| eyre::eyre!("Invalid paste frame: {}", e))?;

            let enc_bytes =
                get_ciphertext_size(meta.total_size as usize).saturating_add(if blake3_integrity {
                    BLAKE3_COMMITMENT_CIPHERTEXT_LEN
                } else {
                    0
                });

            eprintln!(
                "{} {:.2} plain · {} chunks · {:.2} encrypted",
                "Size:".bright_black(),
                indicatif::HumanBytes(meta.total_size),
                meta.total_chunks,
                indicatif::HumanBytes(enc_bytes as u64),
            );

            if enc_bytes == 0 {
                eprintln!(
                    "{} Paste appears incomplete (no data).",
                    "Error:".red().bold()
                );
                return Ok(());
            }

            let pb = make_pb(enc_bytes as u64, "green/yellow", "");
            let num_parts = PARALLELISM.clamp(1, 16);
            let part_size = (enc_bytes as u64).div_ceil(num_parts as u64);

            let buf = Arc::new(std::sync::Mutex::new(vec![0u8; enc_bytes]));
            let dl_failed = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let pb = Arc::new(pb);
            let client = Arc::new(client);
            let url = data_url;

            let mut dl = Vec::new();
            for p in 0..num_parts {
                let s = p as u64 * part_size;
                let e = (s + part_size - 1).min(enc_bytes as u64 - 1);
                if s > e {
                    continue;
                }
                let client = client.clone();
                let url = url.clone();
                let auth = auth.clone();
                let download_token = download_token.clone();
                let buf = buf.clone();
                let pb = pb.clone();
                let dl_failed = dl_failed.clone();

                dl.push(tokio::spawn(async move {
                    for retry in 0..3 {
                        let range = format!("bytes={}-{}", s, e);
                        let request = client.get(&url).header("Range", &range);
                        let request = match &download_token {
                            Some(token) => {
                                request.header(mitsuzo_types::DOWNLOAD_TOKEN_HEADER, token)
                            }
                            None => request.header("X-Password-Hash", &auth),
                        };
                        if let Ok(resp) = request.send().await
                            && resp.status() == reqwest::StatusCode::PARTIAL_CONTENT
                            && let Ok(data) = resp.bytes().await
                            && let Ok((_, _, _, slice, _)) = split_paste_frame_with_nonce(&data)
                            && slice.len() as u64 == e - s + 1
                        {
                            let mut b = buf.lock().expect("download buffer mutex poisoned");
                            b[s as usize..][..slice.len()].copy_from_slice(slice);
                            pb.inc(slice.len() as u64);
                            pb.set_message(indicatif::HumanBytes(pb.position()).to_string());
                            break;
                        }
                        if retry < 2 {
                            tokio::time::sleep(Duration::from_secs(1 << retry)).await;
                        } else {
                            dl_failed.store(true, std::sync::atomic::Ordering::Relaxed);
                        }
                    }
                }));
            }
            for h in dl {
                let _ = h.await;
            }
            pb.finish_and_clear();

            if dl_failed.load(std::sync::atomic::Ordering::Relaxed) {
                eprintln!(
                    "{} Download incomplete — some ranges failed.",
                    "Error:".red().bold()
                );
                return Ok(());
            }

            let encrypted = Arc::try_unwrap(buf)
                .expect("download tasks should release buffer")
                .into_inner()
                .expect("download buffer mutex poisoned");

            // The password-wrapped content key rides in the blob metadata frame
            // fetched above, served only after the server verified the password.
            // Legacy pastes have no envelope: the derived KEK IS the content key.
            let ek = match &meta.key {
                Some(envelope) => {
                    unwrap_content_key(&envelope.wrapped_key, &envelope.wrap_nonce, &derived_key)
                        .map_err(|e| eyre::eyre!("Key unwrap failed: {}", e))?
                }
                None => derived_key,
            };

            finish_decrypt(
                &client,
                &base_url,
                id,
                (&meta, xnonce, blake3_integrity),
                ek,
                encrypted,
                output,
            )
            .await?;
        }
        Commands::Account { action } => match action {
            AccountCommand::Register { name } => {
                register_account(&client, &base_url, name, None).await?;
            }
            AccountCommand::Import { name, phrase } => {
                let phrase = match phrase {
                    Some(p) => Some(p.clone()),
                    None => prompt_mnemonic()?,
                };
                register_account(&client, &base_url, name, phrase).await?;
            }
            AccountCommand::Login {} => {
                login_account(&client, &base_url).await?;
            }
        },
        Commands::Passwd { id } => {
            let current_password = Zeroizing::new(rpassword::prompt_password(format!(
                "{} ",
                "Current password:".cyan().bold()
            ))?);
            let new_password = Zeroizing::new(rpassword::prompt_password(format!(
                "{} ",
                "New password:".cyan().bold()
            ))?);
            let new_password_confirm = Zeroizing::new(rpassword::prompt_password(format!(
                "{} ",
                "Confirm new password:".cyan().bold()
            ))?);

            if new_password.is_empty() {
                eprintln!("{} New password cannot be empty.", "Error:".red().bold());
                return Ok(());
            }
            if new_password != new_password_confirm {
                eprintln!("{} Passwords do not match.", "Error:".red().bold());
                return Ok(());
            }

            let salt_resp = client
                .get(format!("{}/api/paste/{}/salt", base_url, id))
                .send()
                .await?;

            if !salt_resp.status().is_success() {
                eprintln!(
                    "{} Failed to get paste metadata: {}",
                    "Error:".red().bold(),
                    salt_resp.status()
                );
                return Ok(());
            }
            let meta: GetSaltResponse = bitcode::decode(&salt_resp.bytes().await?)?;
            if meta.mode == PasteAuthMode::Recipient {
                eprintln!(
                    "{} Paste is sealed to a user account — password change is not available.",
                    "Error:".red().bold()
                );
                return Ok(());
            }
            let Some(salt_bytes) = meta.salt else {
                eprintln!(
                    "{} Paste metadata is missing the password salt.",
                    "Error:".red().bold()
                );
                return Ok(());
            };

            eprintln!("{} Deriving keys (Argon2id)...", "·".bright_black());

            let (derived_key, mut vk) = derive_keys(&current_password, &salt_bytes)
                .map_err(|e| eyre::eyre!("Key derivation failed: {}", e))?;
            let mut ph = compute_password_hash(&vk, &salt_bytes);
            let auth = base64::engine::general_purpose::STANDARD.encode(ph);
            ph.zeroize();
            vk.zeroize();

            // The wrapped content key is only served with the ciphertext, after
            // the server validates the password. A tiny range request
            // retrieves the metadata frame without downloading the blob.
            let key_resp = client
                .get(format!("{}/api/paste/{}/data", base_url, id))
                .header("X-Password-Hash", &auth)
                .header("Range", "bytes=0-0")
                .send()
                .await?;
            if !key_resp.status().is_success() {
                eprintln!("{} Wrong password.", "Error:".red().bold());
                return Ok(());
            }
            let key_body = key_resp.bytes().await?;
            let envelope = match split_paste_frame_with_nonce(&key_body) {
                Ok((hdr, _, _, _, _)) => hdr.key,
                Err(e) => return Err(eyre::eyre!("Invalid paste frame: {}", e)),
            };

            // Content key: unwrap the envelope. For legacy pastes the derived
            // key IS the content key — changing the password here upgrades the
            // paste to envelope encryption.
            let content_key = Zeroizing::new(match envelope {
                Some(envelope) => {
                    unwrap_content_key(&envelope.wrapped_key, &envelope.wrap_nonce, &derived_key)
                        .map_err(|e| eyre::eyre!("Wrong password: {}", e))?
                }
                None => derived_key,
            });

            let new_setup = encrypt_setup(&new_password, &content_key)
                .map_err(|e| eyre::eyre!("Encryption setup failed: {}", e))?;

            let request = ChangePasswordRequest {
                salt: new_setup.salt,
                password_hash: new_setup.password_hash,
                key: KeyEnvelope {
                    wrap_nonce: new_setup.wrap_nonce,
                    wrapped_key: new_setup.wrapped_key,
                },
            };

            let resp = client
                .post(format!("{}/api/paste/{}/password", base_url, id))
                .header("X-Password-Hash", auth)
                .body(bitcode::encode(&request))
                .send()
                .await?;

            if resp.status().is_success() {
                println!(
                    "{} Password changed for paste {} — content was not re-encrypted",
                    "✓".green().bold(),
                    id.yellow().bold()
                );
            } else if resp.status() == reqwest::StatusCode::UNAUTHORIZED {
                eprintln!("{} Wrong password.", "Error:".red().bold());
            } else {
                eprintln!(
                    "{} Failed to change password: {}",
                    "Error:".red().bold(),
                    resp.status()
                );
            }
        }
        Commands::Config { .. } => unreachable!("config commands are handled before client setup"),
        Commands::Benchmark { .. } => {
            unreachable!("benchmark commands are handled before client setup")
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn failed_file_output_never_sends_burn_receipt() {
        use std::cell::Cell;

        let path = std::env::temp_dir().join(format!(
            "mitsuzo-cli-burn-output-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        write_new_output_file(&path, b"existing").expect("create output");
        let acknowledged = Cell::new(false);
        let result = deliver_paste(
            || write_new_output_file(&path, b"plaintext"),
            async || {
                acknowledged.set(true);
                Ok(())
            },
        )
        .await;
        assert!(result.is_err());
        assert!(!acknowledged.get());
        assert_eq!(std::fs::read(&path).unwrap(), b"existing");

        std::fs::remove_file(&path).unwrap();
        deliver_paste(
            || write_new_output_file(&path, b"plaintext"),
            async || {
                assert_eq!(std::fs::read(&path).unwrap(), b"plaintext");
                acknowledged.set(true);
                Ok(())
            },
        )
        .await
        .unwrap();
        assert!(acknowledged.get());
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn output_file_creation_refuses_to_overwrite() {
        let path =
            std::env::temp_dir().join(format!("mitsuzo-cli-output-test-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        write_new_output_file(&path, b"first").expect("create output");
        let error = write_new_output_file(&path, b"second").expect_err("must not overwrite");
        assert!(error.to_string().contains("Refusing to overwrite"));
        assert_eq!(std::fs::read(&path).expect("read"), b"first");
        let _ = std::fs::remove_file(&path);
    }
}
