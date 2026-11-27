//! Tiny JSON-RPC client (ureq + serde) for the handful of calls we need.

use anyhow::{anyhow, bail, Context, Result};
use base64::Engine as _;
use serde_json::{json, Value};
use std::time::Duration;

pub fn resolve_cluster(url_or_moniker: &str) -> String {
    match url_or_moniker {
        "mainnet" | "mainnet-beta" | "m" => "https://api.mainnet-beta.solana.com".into(),
        "devnet" | "d" => "https://api.devnet.solana.com".into(),
        "testnet" | "t" => "https://api.testnet.solana.com".into(),
        "localhost" | "local" | "l" => "http://127.0.0.1:8899".into(),
        other => other.to_string(),
    }
}

#[derive(Debug, Clone)]
pub struct Account {
    pub lamports: u64,
    pub owner: String,
    pub executable: bool,
    pub data: Vec<u8>,
}

pub struct RpcClient {
    pub url: String,
    agent: ureq::Agent,
}

impl RpcClient {
    pub fn new(url_or_moniker: &str) -> Self {
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(30))
            .user_agent(concat!("dm-scan/", env!("CARGO_PKG_VERSION")))
            .build();
        RpcClient {
            url: resolve_cluster(url_or_moniker),
            agent,
        }
    }

    pub fn call(&self, method: &str, params: Value) -> Result<Value> {
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        let mut last_err = None;
        for attempt in 0..3 {
            match self.agent.post(&self.url).send_json(body.clone()) {
                Ok(resp) => {
                    let v: Value = resp.into_json().context("decoding RPC response")?;
                    if let Some(e) = v.get("error") {
                        bail!("RPC error from {}: {}", self.url, e);
                    }
                    return v
                        .get("result")
                        .cloned()
                        .ok_or_else(|| anyhow!("RPC response missing result"));
                }
                Err(ureq::Error::Status(429, _)) | Err(ureq::Error::Transport(_))
                    if attempt < 2 =>
                {
                    std::thread::sleep(Duration::from_millis(500 * (attempt + 1) as u64));
                    last_err = Some(anyhow!("transient RPC failure"));
                }
                Err(e) => return Err(anyhow!("RPC request to {} failed: {e}", self.url)),
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow!("RPC failed")))
    }

    fn parse_account(v: &Value) -> Result<Option<Account>> {
        if v.is_null() {
            return Ok(None);
        }
        let data_b64 = v["data"][0]
            .as_str()
            .ok_or_else(|| anyhow!("account data missing"))?;
        Ok(Some(Account {
            lamports: v["lamports"].as_u64().unwrap_or(0),
            owner: v["owner"].as_str().unwrap_or_default().to_string(),
            executable: v["executable"].as_bool().unwrap_or(false),
            data: base64::engine::general_purpose::STANDARD
                .decode(data_b64)
                .context("decoding base64 account data")?,
        }))
    }

    pub fn get_account(&self, pubkey: &str) -> Result<Option<Account>> {
        validate_pubkey(pubkey)?;
        let r = self.call(
            "getAccountInfo",
            json!([pubkey, {"encoding": "base64", "commitment": "confirmed"}]),
        )?;
        Self::parse_account(&r["value"])
    }

    pub fn get_multiple_accounts(&self, pubkeys: &[&str]) -> Result<Vec<Option<Account>>> {
        for p in pubkeys {
            validate_pubkey(p)?;
        }
        let r = self.call(
            "getMultipleAccounts",
            json!([pubkeys, {"encoding": "base64", "commitment": "confirmed"}]),
        )?;
        r["value"]
            .as_array()
            .ok_or_else(|| anyhow!("bad getMultipleAccounts response"))?
            .iter()
            .map(Self::parse_account)
            .collect()
    }

    pub fn get_epoch_info(&self) -> Result<Value> {
        self.call("getEpochInfo", json!([{"commitment": "confirmed"}]))
    }

    pub fn get_epoch_schedule(&self) -> Result<Value> {
        self.call("getEpochSchedule", json!([]))
    }
}

pub fn validate_pubkey(s: &str) -> Result<[u8; 32]> {
    let v = bs58::decode(s)
        .into_vec()
        .map_err(|e| anyhow!("invalid base58 address {s}: {e}"))?;
    v.try_into()
        .map_err(|_| anyhow!("address {s} is not 32 bytes"))
}

pub fn encode_pubkey(b: &[u8]) -> String {
    bs58::encode(b).into_string()
}
