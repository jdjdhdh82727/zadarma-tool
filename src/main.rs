use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use clap::{Parser, Subcommand};
use hmac::{Hmac, Mac};
use reqwest::blocking::{multipart, Client};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;

type HmacSha1 = Hmac<Sha1>;

const BASE_URL: &str = "https://api.zadarma.com";

#[derive(Debug, Serialize, Deserialize)]
struct Credentials {
    api_key: String,
    api_secret: String,
}

fn creds_path() -> Result<PathBuf> {
    let base = dirs::config_dir().ok_or_else(|| anyhow!("Could not determine config directory"))?;
    Ok(base.join("zadarma-tool").join("credentials.json"))
}

fn load_credentials(
    key_override: Option<String>,
    secret_override: Option<String>,
) -> Result<Credentials> {
    if let (Some(k), Some(s)) = (key_override, secret_override) {
        if !k.is_empty() && !s.is_empty() {
            return Ok(Credentials {
                api_key: k,
                api_secret: s,
            });
        }
    }

    if let (Ok(k), Ok(s)) = (
        std::env::var("ZADARMA_KEY"),
        std::env::var("ZADARMA_SECRET"),
    ) {
        if !k.is_empty() && !s.is_empty() {
            return Ok(Credentials {
                api_key: k,
                api_secret: s,
            });
        }
    }

    let path = creds_path()?;
    if path.exists() {
        let content = fs::read_to_string(&path)
            .with_context(|| format!("Failed to read {}", path.display()))?;
        let creds: Credentials = serde_json::from_str(&content)?;
        if !creds.api_key.is_empty() && !creds.api_secret.is_empty() {
            return Ok(creds);
        }
    }

    bail!("Not logged in. Run `zadarma-tool auth login` first (or set ZADARMA_KEY and ZADARMA_SECRET).")
}

fn prompt_login(save: bool) -> Result<Credentials> {
    print!("Zadarma API key: ");
    io::stdout().flush()?;
    let mut api_key = String::new();
    io::stdin().read_line(&mut api_key)?;
    let api_key = api_key.trim().to_string();

    let api_secret = rpassword::prompt_password("Zadarma API secret: ")?
        .trim()
        .to_string();

    if api_key.is_empty() || api_secret.is_empty() {
        return Err(anyhow!("API key and API secret cannot be empty"));
    }

    let creds = Credentials {
        api_key,
        api_secret,
    };

    if save {
        let path = creds_path()?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(&creds)?;
        fs::write(&path, json)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        }
        eprintln!("Saved credentials to {}", path.display());
    }

    Ok(creds)
}

fn auth_status() -> Result<()> {
    let env_set = std::env::var("ZADARMA_KEY")
        .map(|v| !v.is_empty())
        .unwrap_or(false)
        && std::env::var("ZADARMA_SECRET")
            .map(|v| !v.is_empty())
            .unwrap_or(false);
    let path = creds_path()?;
    let file_exists = path.exists();

    println!(
        "Logged in via env (ZADARMA_KEY / ZADARMA_SECRET): {}",
        env_set
    );
    println!(
        "Saved credentials file ({}): {}",
        path.display(),
        file_exists
    );
    if file_exists {
        if let Ok(content) = fs::read_to_string(&path) {
            if let Ok(creds) = serde_json::from_str::<Credentials>(&content) {
                let masked = if creds.api_key.len() > 6 {
                    format!(
                        "{}...{}",
                        &creds.api_key[..3],
                        &creds.api_key[creds.api_key.len() - 3..]
                    )
                } else {
                    "***".to_string()
                };
                println!("Active stored key: {}", masked);
            }
        }
    }
    Ok(())
}

fn auth_logout() -> Result<()> {
    let path = creds_path()?;
    if path.exists() {
        fs::remove_file(&path)?;
        println!("Removed stored credentials at {}", path.display());
    } else {
        println!("No stored credentials file found at {}", path.display());
    }
    Ok(())
}

/// Zadarma signature:
/// base64(hmac_sha1_hex(path + query + md5_hex(query), secret))
fn sign_request(path: &str, params: &BTreeMap<String, String>, secret: &str) -> Result<String> {
    let query = encode_query(params);
    let md5_hex = format!("{:x}", md5::compute(query.as_bytes()));
    let payload = format!("{}{}{}", path, query, md5_hex);

    let mut mac =
        HmacSha1::new_from_slice(secret.as_bytes()).map_err(|_| anyhow!("Invalid HMAC key length"))?;
    mac.update(payload.as_bytes());
    let digest_hex = hex_encode(&mac.finalize().into_bytes());
    Ok(B64.encode(digest_hex.as_bytes()))
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

/// Encodes sorted parameters similarly to PHP `http_build_query(..., PHP_QUERY_RFC1738)`
/// (`+` for spaces, percent-encoding unsafe characters).
fn encode_query(params: &BTreeMap<String, String>) -> String {
    params
        .iter()
        .map(|(k, v)| format!("{}={}", form_urlencode(k), form_urlencode(v)))
        .collect::<Vec<_>>()
        .join("&")
}

fn form_urlencode(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 2);
    for b in input.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'*' => {
                out.push(b as char);
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

fn parse_raw_query_into(raw: &str, map: &mut BTreeMap<String, String>) {
    if raw.trim().is_empty() {
        return;
    }
    for pair in raw.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            map.insert(percent_decode(k), percent_decode(v));
        } else if !pair.is_empty() {
            map.insert(percent_decode(pair), String::new());
        }
    }
}

fn percent_decode(s: &str) -> String {
    let plus_replaced = s.replace('+', " ");
    let bytes = plus_replaced.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(val) = u8::from_str_radix(&plus_replaced[i + 1..i + 3], 16) {
                out.push(val);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

struct ZadarmaClient {
    http: Client,
    creds: Credentials,
}

impl ZadarmaClient {
    fn new(creds: Credentials) -> Result<Self> {
        let http = Client::builder().build()?;
        Ok(Self { http, creds })
    }

    fn request(
        &self,
        method: &str,
        path: &str,
        params: BTreeMap<String, String>,
        file_field: Option<(String, PathBuf)>,
    ) -> Result<String> {
        let sig = sign_request(path, &params, &self.creds.api_secret)?;
        let auth_header = format!("{}:{}", self.creds.api_key, sig);
        let query = encode_query(&params);

        let url = if method.eq_ignore_ascii_case("GET") && !query.is_empty() {
            format!("{}{}?{}", BASE_URL, path, query)
        } else {
            format!("{}{}", BASE_URL, path)
        };

        let mut req = match method.to_uppercase().as_str() {
            "GET" => self.http.get(&url),
            "POST" => self.http.post(&url),
            "PUT" => self.http.put(&url),
            "DELETE" => self.http.delete(&url),
            other => return Err(anyhow!("Unsupported HTTP method: {}", other)),
        };

        req = req.header("Authorization", auth_header);

        if let Some((field_name, file_path)) = file_field {
            let mut form = multipart::Form::new();
            for (k, v) in params {
                form = form.text(k, v);
            }
            form = form
                .file(field_name, &file_path)
                .with_context(|| format!("Failed to attach file {}", file_path.display()))?;
            req = req.multipart(form);
        } else if !method.eq_ignore_ascii_case("GET") && !query.is_empty() {
            req = req
                .header("Content-Type", "application/x-www-form-urlencoded")
                .body(query);
        }

        let resp = req.send()?;
        let status = resp.status();
        let text = resp.text()?;
        if !status.is_success() {
            return Err(anyhow!("HTTP {}: {}", status, text));
        }
        Ok(text)
    }
}

#[derive(Parser)]
#[command(
    name = "zadarma-tool",
    version = "1.0.0",
    about = "Zadarma VoIP API CLI"
)]
struct Cli {
    /// Override Zadarma API key
    #[arg(long, global = true)]
    api_key: Option<String>,

    /// Override Zadarma API secret
    #[arg(long, global = true)]
    api_secret: Option<String>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Authentication management (login, status, logout)
    Auth {
        #[command(subcommand)]
        action: AuthAction,
    },
    /// Account balance
    Balance,
    /// Call price lookup
    Price {
        #[arg(long)]
        number: String,
    },
    /// Account timezone
    Timezone,
    /// Current tariff
    Tariff,
    /// Initiate a callback (may incur charges)
    Callback {
        #[arg(long)]
        from: String,
        #[arg(long)]
        to: String,
    },
    /// Initiate a number verification call
    CheckNumber {
        #[arg(long)]
        caller_id: String,
        #[arg(long)]
        code: String,
        #[arg(long)]
        to: String,
    },
    /// HLR lookup
    NumberLookup {
        #[arg(long = "number", required = true)]
        numbers: Vec<String>,
    },
    /// Reference lists (currencies, languages, tariffs)
    Lists {
        #[command(subcommand)]
        action: ListsAction,
    },
    /// SIP numbers management
    Sip {
        #[command(subcommand)]
        action: SipAction,
    },
    /// Call statistics
    Statistics {
        #[command(subcommand)]
        action: StatsAction,
    },
    /// Virtual PBX management
    Pbx {
        #[command(subcommand)]
        action: PbxAction,
    },
    /// Speech recognition
    SpeechRecognition {
        #[command(subcommand)]
        action: SpeechAction,
    },
    /// Direct virtual numbers
    DirectNumbers {
        #[command(subcommand)]
        action: DirectNumbersAction,
    },
    /// Verification documents
    Documents {
        #[command(subcommand)]
        action: DocumentsAction,
    },
    /// Reseller operations
    Reseller {
        #[command(subcommand)]
        action: ResellerAction,
    },
    /// SMS operations
    Sms {
        #[command(subcommand)]
        action: SmsAction,
    },
    /// WebRTC settings
    Webrtc {
        #[command(subcommand)]
        action: WebrtcAction,
    },
    /// eSIM packages and orders
    Esim {
        #[command(subcommand)]
        action: EsimAction,
    },
    /// Verification codes
    Verify {
        #[command(subcommand)]
        action: VerifyAction,
    },
}

#[derive(Subcommand)]
enum AuthAction {
    /// Prompt for API key and secret and save locally
    Login,
    /// Show current authentication status
    Status,
    /// Remove saved credentials
    Logout,
}

#[derive(Subcommand)]
enum ListsAction {
    Currencies,
    Languages,
    Tariffs {
        #[arg(long, default_value = "USD")]
        currency: String,
    },
}

#[derive(Subcommand)]
enum SipAction {
    List,
    Status { id: String },
    Callerid {
        #[arg(long)]
        id: String,
        #[arg(long)]
        number: String,
    },
    GetRedirection {
        #[arg(long)]
        id: String,
    },
    SetRedirection {
        #[arg(long)]
        id: String,
        #[arg(long)]
        status: String,
    },
    Create {
        #[arg(long)]
        callerid: String,
        #[arg(long)]
        name: String,
        #[arg(long)]
        password: String,
    },
    Password {
        id: String,
        #[arg(long)]
        value: String,
    },
}

#[derive(Subcommand)]
enum StatsAction {
    Overall {
        #[arg(long)]
        start: String,
        #[arg(long)]
        end: String,
    },
    Pbx {
        #[arg(long)]
        start: String,
        #[arg(long)]
        end: String,
        #[arg(long, default_value = "2")]
        version: String,
    },
    CallbackWidget {
        #[arg(long)]
        start: String,
        #[arg(long)]
        end: String,
    },
    IncomingCalls {
        #[arg(long)]
        start: String,
        #[arg(long)]
        end: String,
    },
}

#[derive(Subcommand)]
enum PbxAction {
    GetRedirection {
        #[arg(long)]
        pbx_number: String,
    },
    SetRedirection {
        #[arg(long)]
        pbx_number: String,
        #[arg(long)]
        destination: String,
        #[arg(long, default_value = "always")]
        condition: String,
        #[arg(long, default_value = "on")]
        status: String,
        #[arg(long, default_value = "phone")]
        r#type: String,
    },
    RecordRequest {
        #[arg(long)]
        pbx_call_id: String,
    },
    RecordDelete {
        #[arg(long)]
        call_id: String,
    },
    WaitmelodyUpload {
        #[arg(long)]
        file: PathBuf,
    },
    WaitmelodySwitch {
        #[arg(long)]
        melody: String,
        #[arg(long)]
        state: String,
    },
    WaitmelodyDelete,
    CallinfoGet,
    CallinfoSetUrl {
        #[arg(long)]
        url: String,
    },
    CallinfoDeleteUrl,
    CallinfoNotifications {
        #[arg(long, default_value = "true")]
        notify_start: String,
        #[arg(long, default_value = "true")]
        notify_end: String,
    },
    Create {
        #[arg(long)]
        password: String,
    },
    WebhooksGet,
    WebhooksSetUrl {
        #[arg(long)]
        url: String,
    },
    WebhooksDeleteUrl,
    WebhooksHooks {
        #[arg(long, default_value = "")]
        params: String,
    },
    InternalList,
    InternalStatus { extension: String },
    InternalInfo { extension: String },
    InternalRecording {
        #[arg(long)]
        id: String,
        #[arg(long)]
        status: String,
    },
    InternalCreate {
        #[arg(long)]
        quantity: u32,
        #[arg(long)]
        start_number: u32,
    },
    InternalGetPassword { extension: String },
    InternalSetPassword {
        extension: String,
        #[arg(long)]
        value: String,
    },
    InternalEdit {
        extension: String,
        #[arg(long)]
        supervisor_status: String,
    },
    InternalSetCallerid {
        extension: String,
        #[arg(long)]
        number: String,
    },
    InternalDeleteCallerid { extension: String },
    IvrSoundsList,
    IvrSoundsUpload {
        #[arg(long)]
        name: String,
        #[arg(long)]
        file: PathBuf,
    },
    IvrSoundsDelete {
        #[arg(long)]
        id: String,
    },
    IvrList,
    IvrCreate {
        #[arg(long, default_value = "true")]
        buy: String,
    },
    IvrDelete {
        #[arg(long)]
        menu_id: String,
    },
    IvrScenarioList {
        #[arg(long, default_value = "0")]
        menu_id: String,
    },
    IvrScenarioCreate {
        #[arg(long)]
        menu_id: String,
        #[arg(long)]
        extension: String,
        #[arg(long)]
        push_button: String,
        #[arg(long)]
        title: String,
    },
    IvrScenarioEdit {
        #[arg(long, default_value = "")]
        params: String,
    },
    IvrScenarioDelete {
        #[arg(long)]
        scenario_id: String,
    },
}

#[derive(Subcommand)]
enum SpeechAction {
    Get {
        #[arg(long)]
        call_id: String,
    },
    Request {
        #[arg(long)]
        call_id: String,
    },
}

#[derive(Subcommand)]
enum DirectNumbersAction {
    List,
    Number {
        #[arg(long)]
        number: String,
    },
    GetAutoprolongation {
        #[arg(long)]
        number: String,
    },
    SetAutoprolongation {
        #[arg(long)]
        number: String,
        #[arg(long)]
        value: String,
    },
    CheckingWrongs {
        #[arg(long, default_value = "0")]
        group_id: String,
    },
    Countries,
    Country {
        #[arg(long)]
        country: String,
    },
    SetCallerName {
        #[arg(long)]
        number: String,
        #[arg(long)]
        caller_name: String,
    },
    SetSipId {
        #[arg(long)]
        number: String,
        #[arg(long)]
        sip_id: String,
    },
    Available { direction_id: String },
    Order {
        #[arg(long)]
        direction_id: String,
        #[arg(long, default_value = "0")]
        documents_group_id: String,
    },
    Prolong {
        #[arg(long)]
        number: String,
        #[arg(long, default_value = "1")]
        months: String,
    },
    GetIncomingChannels,
    SetIncomingChannels {
        #[arg(long)]
        number: String,
        #[arg(long)]
        channels: String,
    },
    ReceiveSms {
        #[arg(long)]
        number: String,
        #[arg(long)]
        value: String,
    },
}

#[derive(Subcommand)]
enum DocumentsAction {
    Files,
    GroupsList,
    GroupsGet { group_id: String },
    GroupsValid {
        group_id: String,
        #[arg(long)]
        direction_id: String,
    },
    GroupsCreate {
        #[arg(long)]
        query: String,
    },
    GroupsUpdate {
        group_id: String,
        #[arg(long)]
        query: String,
    },
    Upload {
        #[arg(long)]
        group_id: String,
        #[arg(long)]
        document_type: String,
        #[arg(long)]
        file: PathBuf,
    },
}

#[derive(Subcommand)]
enum ResellerAction {
    AccountInfo,
    MoneyTransfer {
        #[arg(long)]
        amount: String,
        #[arg(long, default_value = "USD")]
        currency: String,
        #[arg(long, default_value = "to_user")]
        r#type: String,
        #[arg(long, default_value = "")]
        extra: String,
    },
    UsersPhones {
        #[arg(long)]
        user_id: String,
    },
    UsersPhonesAdd {
        #[arg(long)]
        user_id: String,
        #[arg(long)]
        number: String,
    },
    UsersPhonesUpdate {
        #[arg(long)]
        id: String,
        #[arg(long)]
        user_id: String,
        #[arg(long)]
        number: String,
    },
    UsersPhonesProveBySms {
        #[arg(long)]
        user_id: String,
        #[arg(long)]
        number: String,
    },
    UsersPhonesProveByCallback {
        #[arg(long)]
        user_id: String,
        #[arg(long)]
        number: String,
    },
    UsersPhonesConfirm {
        #[arg(long)]
        user_id: String,
        #[arg(long)]
        number: String,
        #[arg(long)]
        code: String,
    },
    UsersRegister {
        #[arg(long)]
        email: String,
        #[arg(long)]
        country: String,
        #[arg(long)]
        first_name: String,
    },
    UsersConfirm {
        #[arg(long)]
        email: String,
        #[arg(long)]
        code: String,
    },
    UsersList,
    UsersFind {
        #[arg(long, default_value = "")]
        query: String,
    },
    UsersTopup {
        #[arg(long)]
        user_id: String,
        #[arg(long)]
        amount: String,
        #[arg(long, default_value = "USD")]
        currency: String,
    },
    UsersGetApiKey {
        #[arg(long)]
        user_id: String,
    },
    UsersCreateApiKey {
        #[arg(long, default_value = "")]
        user_id: String,
    },
}

#[derive(Subcommand)]
enum SmsAction {
    Send {
        #[arg(long)]
        message: String,
        #[arg(long = "number", required = true)]
        numbers: Vec<String>,
    },
    Templates,
    Senderid {
        #[arg(long)]
        phones: String,
    },
}

#[derive(Subcommand)]
enum WebrtcAction {
    GetKey {
        #[arg(long)]
        sip: String,
    },
    Create {
        #[arg(long)]
        domain: String,
    },
    Get,
    Update {
        #[arg(long, default_value = "")]
        params: String,
    },
    Delete,
    AddDomain {
        #[arg(long)]
        domain: String,
    },
    RemoveDomain {
        #[arg(long)]
        domain: String,
    },
}

#[derive(Subcommand)]
enum EsimAction {
    Devices,
    Packages,
    Orders,
    Order { iccid: String },
    CreateOrder {
        #[arg(long)]
        package_id: String,
    },
}

#[derive(Subcommand)]
enum VerifyAction {
    Send {
        #[arg(long, default_value = "sms")]
        channel: String,
        #[arg(long)]
        to: String,
    },
    Check {
        #[arg(long)]
        code: String,
        #[arg(long)]
        request_id: String,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    if let Commands::Auth { action } = cli.command {
        return match action {
            AuthAction::Login => {
                prompt_login(true)?;
                Ok(())
            }
            AuthAction::Status => auth_status(),
            AuthAction::Logout => auth_logout(),
        };
    }

    let creds = load_credentials(cli.api_key, cli.api_secret)?;
    let client = ZadarmaClient::new(creds)?;
    let mut p = BTreeMap::new();

    let out = match cli.command {
        Commands::Auth { .. } => unreachable!(),
        Commands::Balance => client.request("GET", "/v1/info/balance/", p, None)?,
        Commands::Price { number } => {
            p.insert("number".into(), number);
            client.request("GET", "/v1/info/price/", p, None)?
        }
        Commands::Timezone => client.request("GET", "/v1/info/timezone/", p, None)?,
        Commands::Tariff => client.request("GET", "/v1/tariff/", p, None)?,
        Commands::Callback { from, to } => {
            p.insert("from".into(), from);
            p.insert("to".into(), to);
            client.request("GET", "/v1/request/callback/", p, None)?
        }
        Commands::CheckNumber {
            caller_id,
            code,
            to,
        } => {
            p.insert("caller_id".into(), caller_id);
            p.insert("code".into(), code);
            p.insert("to".into(), to);
            client.request("GET", "/v1/request/checknumber/", p, None)?
        }
        Commands::NumberLookup { numbers } => {
            for (i, num) in numbers.into_iter().enumerate() {
                p.insert(format!("numbers[{}]", i), num);
            }
            client.request("POST", "/v1/info/number_lookup/", p, None)?
        }
        Commands::Lists { action } => match action {
            ListsAction::Currencies => client.request("GET", "/v1/info/lists/currencies/", p, None)?,
            ListsAction::Languages => client.request("GET", "/v1/info/lists/languages/", p, None)?,
            ListsAction::Tariffs { currency } => {
                p.insert("currency".into(), currency);
                client.request("GET", "/v1/info/lists/tariffs/", p, None)?
            }
        },
        Commands::Sip { action } => match action {
            SipAction::List => client.request("GET", "/v1/sip/", p, None)?,
            SipAction::Status { id } => {
                let path = format!("/v1/sip/{}/status/", id);
                client.request("GET", &path, p, None)?
            }
            SipAction::Callerid { id, number } => {
                p.insert("id".into(), id);
                p.insert("number".into(), number);
                client.request("PUT", "/v1/sip/callerid/", p, None)?
            }
            SipAction::GetRedirection { id } => {
                p.insert("id".into(), id);
                client.request("GET", "/v1/sip/redirection/", p, None)?
            }
            SipAction::SetRedirection { id, status } => {
                p.insert("id".into(), id);
                p.insert("status".into(), status);
                client.request("PUT", "/v1/sip/redirection/", p, None)?
            }
            SipAction::Create {
                callerid,
                name,
                password,
            } => {
                p.insert("callerid".into(), callerid);
                p.insert("name".into(), name);
                p.insert("password".into(), password);
                client.request("POST", "/v1/sip/create/", p, None)?
            }
            SipAction::Password { id, value } => {
                p.insert("value".into(), value);
                let path = format!("/v1/sip/{}/password/", id);
                client.request("PUT", &path, p, None)?
            }
        },
        Commands::Statistics { action } => match action {
            StatsAction::Overall { start, end } => {
                p.insert("start".into(), start);
                p.insert("end".into(), end);
                client.request("GET", "/v1/statistics/", p, None)?
            }
            StatsAction::Pbx {
                start,
                end,
                version,
            } => {
                p.insert("start".into(), start);
                p.insert("end".into(), end);
                p.insert("version".into(), version);
                client.request("GET", "/v1/statistics/pbx/", p, None)?
            }
            StatsAction::CallbackWidget { start, end } => {
                p.insert("start".into(), start);
                p.insert("end".into(), end);
                client.request("GET", "/v1/statistics/callback_widget/", p, None)?
            }
            StatsAction::IncomingCalls { start, end } => {
                p.insert("start".into(), start);
                p.insert("end".into(), end);
                client.request("GET", "/v1/statistics/incoming-calls/", p, None)?
            }
        },
        Commands::Pbx { action } => match action {
            PbxAction::GetRedirection { pbx_number } => {
                p.insert("pbx_number".into(), pbx_number);
                client.request("GET", "/v1/pbx/redirection/", p, None)?
            }
            PbxAction::SetRedirection {
                pbx_number,
                destination,
                condition,
                status,
                r#type,
            } => {
                p.insert("pbx_number".into(), pbx_number);
                p.insert("destination".into(), destination);
                p.insert("condition".into(), condition);
                p.insert("status".into(), status);
                p.insert("type".into(), r#type);
                client.request("POST", "/v1/pbx/redirection/", p, None)?
            }
            PbxAction::RecordRequest { pbx_call_id } => {
                p.insert("pbx_call_id".into(), pbx_call_id);
                client.request("GET", "/v1/pbx/record/request/", p, None)?
            }
            PbxAction::RecordDelete { call_id } => {
                p.insert("call_id".into(), call_id);
                client.request("DELETE", "/v1/pbx/record/request/", p, None)?
            }
            PbxAction::WaitmelodyUpload { file } => client.request(
                "POST",
                "/v1/pbx/waitmelody/upload/",
                p,
                Some(("file".into(), file)),
            )?,
            PbxAction::WaitmelodySwitch { melody, state } => {
                p.insert("melody".into(), melody);
                p.insert("state".into(), state);
                client.request("PUT", "/v1/pbx/waitmelody/switch/", p, None)?
            }
            PbxAction::WaitmelodyDelete => {
                client.request("DELETE", "/v1/pbx/waitmelody/delete/", p, None)?
            }
            PbxAction::CallinfoGet => client.request("GET", "/v1/pbx/callinfo/", p, None)?,
            PbxAction::CallinfoSetUrl { url } => {
                p.insert("url".into(), url);
                client.request("POST", "/v1/pbx/callinfo/url/", p, None)?
            }
            PbxAction::CallinfoDeleteUrl => {
                client.request("DELETE", "/v1/pbx/callinfo/url/", p, None)?
            }
            PbxAction::CallinfoNotifications {
                notify_start,
                notify_end,
            } => {
                p.insert("notify_start".into(), notify_start);
                p.insert("notify_end".into(), notify_end);
                client.request("POST", "/v1/pbx/callinfo/notifications/", p, None)?
            }
            PbxAction::Create { password } => {
                p.insert("password".into(), password);
                client.request("POST", "/v1/pbx/create/", p, None)?
            }
            PbxAction::WebhooksGet => client.request("GET", "/v1/pbx/webhooks/", p, None)?,
            PbxAction::WebhooksSetUrl { url } => {
                p.insert("url".into(), url);
                client.request("POST", "/v1/pbx/webhooks/url/", p, None)?
            }
            PbxAction::WebhooksDeleteUrl => {
                client.request("DELETE", "/v1/pbx/webhooks/url/", p, None)?
            }
            PbxAction::WebhooksHooks { params } => {
                parse_raw_query_into(&params, &mut p);
                client.request("POST", "/v1/pbx/webhooks/hooks/", p, None)?
            }
            PbxAction::InternalList => client.request("GET", "/v1/pbx/internal/", p, None)?,
            PbxAction::InternalStatus { extension } => {
                let path = format!("/v1/pbx/internal/{}/status/", extension);
                client.request("GET", &path, p, None)?
            }
            PbxAction::InternalInfo { extension } => {
                let path = format!("/v1/pbx/internal/{}/info/", extension);
                client.request("GET", &path, p, None)?
            }
            PbxAction::InternalRecording { id, status } => {
                p.insert("id".into(), id);
                p.insert("status".into(), status);
                client.request("PUT", "/v1/pbx/internal/recording/", p, None)?
            }
            PbxAction::InternalCreate {
                quantity,
                start_number,
            } => {
                p.insert("quantity".into(), quantity.to_string());
                p.insert("start_number".into(), start_number.to_string());
                client.request("POST", "/v1/pbx/internal/create/", p, None)?
            }
            PbxAction::InternalGetPassword { extension } => {
                let path = format!("/v1/pbx/internal/{}/password/", extension);
                client.request("GET", &path, p, None)?
            }
            PbxAction::InternalSetPassword { extension, value } => {
                p.insert("value".into(), value);
                let path = format!("/v1/pbx/internal/{}/password/", extension);
                client.request("PUT", &path, p, None)?
            }
            PbxAction::InternalEdit {
                extension,
                supervisor_status,
            } => {
                p.insert("supervisor_status".into(), supervisor_status);
                let path = format!("/v1/pbx/internal/{}/edit/", extension);
                client.request("PUT", &path, p, None)?
            }
            PbxAction::InternalSetCallerid { extension, number } => {
                p.insert("number".into(), number);
                let path = format!("/v1/pbx/internal/{}/callerid/", extension);
                client.request("PUT", &path, p, None)?
            }
            PbxAction::InternalDeleteCallerid { extension } => {
                let path = format!("/v1/pbx/internal/{}/callerid/", extension);
                client.request("DELETE", &path, p, None)?
            }
            PbxAction::IvrSoundsList => client.request("GET", "/v1/pbx/ivr/sounds/list/", p, None)?,
            PbxAction::IvrSoundsUpload { name, file } => {
                p.insert("name".into(), name);
                client.request(
                    "POST",
                    "/v1/pbx/ivr/sounds/upload/",
                    p,
                    Some(("file".into(), file)),
                )?
            }
            PbxAction::IvrSoundsDelete { id } => {
                p.insert("id".into(), id);
                client.request("DELETE", "/v1/pbx/ivr/sounds/delete/", p, None)?
            }
            PbxAction::IvrList => client.request("GET", "/v1/pbx/ivr/", p, None)?,
            PbxAction::IvrCreate { buy } => {
                p.insert("buy".into(), buy);
                client.request("POST", "/v1/pbx/ivr/create/", p, None)?
            }
            PbxAction::IvrDelete { menu_id } => {
                p.insert("menu_id".into(), menu_id);
                client.request("DELETE", "/v1/pbx/ivr/delete/", p, None)?
            }
            PbxAction::IvrScenarioList { menu_id } => {
                p.insert("menu_id".into(), menu_id);
                client.request("GET", "/v1/pbx/ivr/scenario/", p, None)?
            }
            PbxAction::IvrScenarioCreate {
                menu_id,
                extension,
                push_button,
                title,
            } => {
                p.insert("menu_id".into(), menu_id);
                p.insert("extension".into(), extension);
                p.insert("push_button".into(), push_button);
                p.insert("title".into(), title);
                client.request("POST", "/v1/pbx/ivr/scenario/create/", p, None)?
            }
            PbxAction::IvrScenarioEdit { params } => {
                parse_raw_query_into(&params, &mut p);
                client.request("PUT", "/v1/pbx/ivr/scenario/edit/", p, None)?
            }
            PbxAction::IvrScenarioDelete { scenario_id } => {
                p.insert("scenario_id".into(), scenario_id);
                client.request("DELETE", "/v1/pbx/ivr/scenario/delete/", p, None)?
            }
        },
        Commands::SpeechRecognition { action } => match action {
            SpeechAction::Get { call_id } => {
                p.insert("call_id".into(), call_id);
                client.request("GET", "/v1/speech_recognition/", p, None)?
            }
            SpeechAction::Request { call_id } => {
                p.insert("call_id".into(), call_id);
                client.request("PUT", "/v1/speech_recognition/", p, None)?
            }
        },
        Commands::DirectNumbers { action } => match action {
            DirectNumbersAction::List => client.request("GET", "/v1/direct_numbers/", p, None)?,
            DirectNumbersAction::Number { number } => {
                p.insert("number".into(), number);
                client.request("GET", "/v1/direct_numbers/number/", p, None)?
            }
            DirectNumbersAction::GetAutoprolongation { number } => {
                p.insert("number".into(), number);
                client.request("GET", "/v1/direct_numbers/autoprolongation/", p, None)?
            }
            DirectNumbersAction::SetAutoprolongation { number, value } => {
                p.insert("number".into(), number);
                p.insert("value".into(), value);
                client.request("PUT", "/v1/direct_numbers/autoprolongation/", p, None)?
            }
            DirectNumbersAction::CheckingWrongs { group_id } => {
                p.insert("group_id".into(), group_id);
                client.request("GET", "/v1/direct_numbers/checking-wrongs/", p, None)?
            }
            DirectNumbersAction::Countries => {
                client.request("GET", "/v1/direct_numbers/countries/", p, None)?
            }
            DirectNumbersAction::Country { country } => {
                p.insert("country".into(), country);
                client.request("GET", "/v1/direct_numbers/country/", p, None)?
            }
            DirectNumbersAction::SetCallerName {
                number,
                caller_name,
            } => {
                p.insert("number".into(), number);
                p.insert("caller_name".into(), caller_name);
                client.request("PUT", "/v1/direct_numbers/set_caller_name/", p, None)?
            }
            DirectNumbersAction::SetSipId { number, sip_id } => {
                p.insert("number".into(), number);
                p.insert("sip_id".into(), sip_id);
                client.request("PUT", "/v1/direct_numbers/set_sip_id/", p, None)?
            }
            DirectNumbersAction::Available { direction_id } => {
                let path = format!("/v1/direct_numbers/available/{}/", direction_id);
                client.request("GET", &path, p, None)?
            }
            DirectNumbersAction::Order {
                direction_id,
                documents_group_id,
            } => {
                p.insert("direction_id".into(), direction_id);
                p.insert("documents_group_id".into(), documents_group_id);
                client.request("POST", "/v1/direct_numbers/order/", p, None)?
            }
            DirectNumbersAction::Prolong { number, months } => {
                p.insert("number".into(), number);
                p.insert("months".into(), months);
                client.request("POST", "/v1/direct_numbers/prolong/", p, None)?
            }
            DirectNumbersAction::GetIncomingChannels => {
                client.request("GET", "/v1/direct_numbers/incoming_channels/", p, None)?
            }
            DirectNumbersAction::SetIncomingChannels { number, channels } => {
                p.insert("number".into(), number);
                p.insert("channels".into(), channels);
                client.request("PUT", "/v1/direct_numbers/incoming_channels/", p, None)?
            }
            DirectNumbersAction::ReceiveSms { number, value } => {
                p.insert("number".into(), number);
                p.insert("value".into(), value);
                client.request("PUT", "/v1/direct_numbers/receive_sms/", p, None)?
            }
        },
        Commands::Documents { action } => match action {
            DocumentsAction::Files => client.request("GET", "/v1/documents/files/", p, None)?,
            DocumentsAction::GroupsList => {
                client.request("GET", "/v1/documents/groups/list/", p, None)?
            }
            DocumentsAction::GroupsGet { group_id } => {
                let path = format!("/v1/documents/groups/get/{}/", group_id);
                client.request("GET", &path, p, None)?
            }
            DocumentsAction::GroupsValid {
                group_id,
                direction_id,
            } => {
                p.insert("direction_id".into(), direction_id);
                let path = format!("/v1/documents/groups/valid/{}/", group_id);
                client.request("GET", &path, p, None)?
            }
            DocumentsAction::GroupsCreate { query } => {
                parse_raw_query_into(&query, &mut p);
                client.request("POST", "/v1/documents/groups/create/", p, None)?
            }
            DocumentsAction::GroupsUpdate { group_id, query } => {
                parse_raw_query_into(&query, &mut p);
                let path = format!("/v1/documents/groups/update/{}/", group_id);
                client.request("PUT", &path, p, None)?
            }
            DocumentsAction::Upload {
                group_id,
                document_type,
                file,
            } => {
                p.insert("group_id".into(), group_id);
                p.insert("document_type".into(), document_type);
                client.request(
                    "POST",
                    "/v1/documents/upload/",
                    p,
                    Some(("file".into(), file)),
                )?
            }
        },
        Commands::Reseller { action } => match action {
            ResellerAction::AccountInfo => {
                client.request("GET", "/v1/reseller/account/info/", p, None)?
            }
            ResellerAction::MoneyTransfer {
                amount,
                currency,
                r#type,
                extra,
            } => {
                p.insert("amount".into(), amount);
                p.insert("currency".into(), currency);
                p.insert("type".into(), r#type);
                parse_raw_query_into(&extra, &mut p);
                client.request("POST", "/v1/reseller/account/money_transfer/", p, None)?
            }
            ResellerAction::UsersPhones { user_id } => {
                p.insert("user_id".into(), user_id);
                client.request("GET", "/v1/reseller/users/phones/", p, None)?
            }
            ResellerAction::UsersPhonesAdd { user_id, number } => {
                p.insert("user_id".into(), user_id);
                p.insert("number".into(), number);
                client.request("POST", "/v1/reseller/users/phones/add/", p, None)?
            }
            ResellerAction::UsersPhonesUpdate {
                id,
                user_id,
                number,
            } => {
                p.insert("id".into(), id);
                p.insert("user_id".into(), user_id);
                p.insert("number".into(), number);
                client.request("POST", "/v1/reseller/users/phones/update/", p, None)?
            }
            ResellerAction::UsersPhonesProveBySms { user_id, number } => {
                p.insert("user_id".into(), user_id);
                p.insert("number".into(), number);
                client.request("POST", "/v1/reseller/users/phones/prove_by_sms/", p, None)?
            }
            ResellerAction::UsersPhonesProveByCallback { user_id, number } => {
                p.insert("user_id".into(), user_id);
                p.insert("number".into(), number);
                client.request("POST", "/v1/reseller/users/phones/prove_by_callback/", p, None)?
            }
            ResellerAction::UsersPhonesConfirm {
                user_id,
                number,
                code,
            } => {
                p.insert("user_id".into(), user_id);
                p.insert("number".into(), number);
                p.insert("code".into(), code);
                client.request("POST", "/v1/reseller/users/phones/confirm/", p, None)?
            }
            ResellerAction::UsersRegister {
                email,
                country,
                first_name,
            } => {
                p.insert("email".into(), email);
                p.insert("country".into(), country);
                p.insert("first_name".into(), first_name);
                client.request("POST", "/v1/reseller/users/registration/new/", p, None)?
            }
            ResellerAction::UsersConfirm { email, code } => {
                p.insert("email".into(), email);
                p.insert("code".into(), code);
                client.request("POST", "/v1/reseller/users/registration/confirm/", p, None)?
            }
            ResellerAction::UsersList => {
                client.request("GET", "/v1/reseller/users/list/", p, None)?
            }
            ResellerAction::UsersFind { query } => {
                parse_raw_query_into(&query, &mut p);
                client.request("GET", "/v1/reseller/users/find/", p, None)?
            }
            ResellerAction::UsersTopup {
                user_id,
                amount,
                currency,
            } => {
                p.insert("user_id".into(), user_id);
                p.insert("amount".into(), amount);
                p.insert("currency".into(), currency);
                client.request("POST", "/v1/reseller/users/topup/", p, None)?
            }
            ResellerAction::UsersGetApiKey { user_id } => {
                p.insert("user_id".into(), user_id);
                client.request("GET", "/v1/reseller/users/api_key/", p, None)?
            }
            ResellerAction::UsersCreateApiKey { user_id } => {
                p.insert("user_id".into(), user_id);
                client.request("POST", "/v1/reseller/users/api_key/", p, None)?
            }
        },
        Commands::Sms { action } => match action {
            SmsAction::Send { message, numbers } => {
                p.insert("message".into(), message);
                for (i, num) in numbers.into_iter().enumerate() {
                    p.insert(format!("number[{}]", i), num);
                }
                client.request("POST", "/v1/sms/send/", p, None)?
            }
            SmsAction::Templates => client.request("GET", "/v1/sms/templates/", p, None)?,
            SmsAction::Senderid { phones } => {
                p.insert("phones".into(), phones);
                client.request("GET", "/v1/sms/senderid/", p, None)?
            }
        },
        Commands::Webrtc { action } => match action {
            WebrtcAction::GetKey { sip } => {
                p.insert("sip".into(), sip);
                client.request("GET", "/v1/webrtc/get_key/", p, None)?
            }
            WebrtcAction::Create { domain } => {
                p.insert("domain".into(), domain);
                client.request("POST", "/v1/webrtc/create/", p, None)?
            }
            WebrtcAction::Get => client.request("GET", "/v1/webrtc/", p, None)?,
            WebrtcAction::Update { params } => {
                parse_raw_query_into(&params, &mut p);
                client.request("PUT", "/v1/webrtc/", p, None)?
            }
            WebrtcAction::Delete => client.request("DELETE", "/v1/webrtc/", p, None)?,
            WebrtcAction::AddDomain { domain } => {
                p.insert("domain".into(), domain);
                client.request("POST", "/v1/webrtc/domain/", p, None)?
            }
            WebrtcAction::RemoveDomain { domain } => {
                p.insert("domain".into(), domain);
                client.request("DELETE", "/v1/webrtc/domain/", p, None)?
            }
        },
        Commands::Esim { action } => match action {
            EsimAction::Devices => client.request("GET", "/v1/esim/devices/", p, None)?,
            EsimAction::Packages => client.request("GET", "/v1/esim/packages/", p, None)?,
            EsimAction::Orders => client.request("GET", "/v1/esim/order/", p, None)?,
            EsimAction::Order { iccid } => {
                let path = format!("/v1/esim/order/{}/", iccid);
                client.request("GET", &path, p, None)?
            }
            EsimAction::CreateOrder { package_id } => {
                p.insert("package_id".into(), package_id);
                client.request("POST", "/v1/esim/order/create/", p, None)?
            }
        },
        Commands::Verify { action } => match action {
            VerifyAction::Send { channel, to } => {
                p.insert("channel".into(), channel);
                p.insert("to".into(), to);
                client.request("POST", "/v1/verify/", p, None)?
            }
            VerifyAction::Check { code, request_id } => {
                p.insert("code".into(), code);
                p.insert("request_id".into(), request_id);
                client.request("POST", "/v1/verify/check/", p, None)?
            }
        },
    };

    println!("{}", out);
    Ok(())
}
