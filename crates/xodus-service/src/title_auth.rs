use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::prelude::*;
use chrono::Utc;
use p256::ecdsa::signature::hazmat::PrehashSigner;
use p256::ecdsa::{Signature, SigningKey};
use sha2::{Digest, Sha256};
use xodus::models::xgameruntime::xuser::{TokenAndSignatureRequest, TokenAndSignatureResponse};
use xodus::tokens::TokenManager;
use xodus::xal::XalAuthenticator;
use xodus::xal::response::{DeviceToken, SisuRPSAuthorizationResponse, XSTSToken};

const SIGNATURE_VERSION: u32 = 1;
const MAX_BODY_BYTES: usize = 0x2000;
const REFRESH_MARGIN: chrono::TimeDelta = chrono::TimeDelta::minutes(5);
const RETRY_AFTER: Duration = Duration::from_secs(5 * 60);
const FILETIME_UNIX_OFFSET: i64 = 11_644_473_600;

struct TitleSession {
    auth: XalAuthenticator,
    key: p256::SecretKey,
    device_token: DeviceToken,
    sisu: SisuRPSAuthorizationResponse,
    xsts: HashMap<String, XSTSToken>,
    failed: HashMap<String, Instant>,
}

#[derive(Default)]
pub struct TitleSessions {
    sessions: HashMap<(String, u32), TitleSession>,
    failed: HashMap<(String, u32), Instant>,
}

impl TitleSession {
    async fn establish(
        client: &reqwest::Client,
        tokens: &TokenManager,
        client_id: &str,
        title_id: u32,
    ) -> Result<Self, String> {
        let (auth, sisu, device_token) =
            xodus::auth::do_sisu(client, tokens, client_id, i64::from(title_id))
                .await
                .map_err(|err| format!("SISU sign-in failed: {err}"))?;
        let claimed = sisu
            .title_token
            .display_claims
            .as_ref()
            .and_then(|claims| claims.xti.get("tid"))
            .cloned()
            .unwrap_or_default();
        if claimed != title_id.to_string() {
            return Err(format!("SISU issued a title token for title {claimed:?}"));
        }
        let key = auth.request_signer().keypair;
        Ok(Self {
            auth,
            key,
            device_token,
            sisu,
            xsts: HashMap::new(),
            failed: HashMap::new(),
        })
    }

    fn expired(&self) -> bool {
        let limit = Utc::now() + REFRESH_MARGIN;
        [
            self.device_token.not_after,
            self.sisu.title_token.not_after,
            self.sisu.user_token.not_after,
        ]
        .iter()
        .any(|not_after| *not_after <= limit)
    }

    async fn xsts_token(
        &mut self,
        relying_party: &str,
        force_refresh: bool,
    ) -> Result<&XSTSToken, String> {
        if force_refresh {
            self.xsts.remove(relying_party);
        }
        let fresh = self
            .xsts
            .get(relying_party)
            .is_some_and(|token| token.not_after > Utc::now() + REFRESH_MARGIN);
        if !fresh {
            if let Some(until) = self.failed.get(relying_party)
                && Instant::now() < *until
            {
                return Err(format!("XSTS refused {relying_party} recently"));
            }
            let token = self
                .auth
                .get_xsts_token(
                    Some(&self.device_token),
                    Some(&self.sisu.title_token),
                    Some(&self.sisu.user_token),
                    relying_party,
                )
                .await;
            match token {
                Ok(token) => {
                    self.failed.remove(relying_party);
                    self.xsts.insert(relying_party.to_string(), token);
                }
                Err(err) => {
                    self.failed
                        .insert(relying_party.to_string(), Instant::now() + RETRY_AFTER);
                    return Err(format!("XSTS refused {relying_party}: {err:?}"));
                }
            }
        }
        Ok(&self.xsts[relying_party])
    }
}

impl TitleSessions {
    async fn session(
        &mut self,
        client: &reqwest::Client,
        tokens: &TokenManager,
        client_id: &str,
        title_id: u32,
    ) -> Result<&mut TitleSession, String> {
        let key = (client_id.to_string(), title_id);
        if self.sessions.get(&key).is_none_or(TitleSession::expired) {
            self.sessions.remove(&key);
            if let Some(until) = self.failed.get(&key)
                && Instant::now() < *until
            {
                return Err(format!("SISU sign-in for title {title_id} failed recently"));
            }
            tracing::info!("Signing in to Xbox Live for title {title_id}");
            match TitleSession::establish(client, tokens, client_id, title_id).await {
                Ok(session) => {
                    self.failed.remove(&key);
                    self.sessions.insert(key.clone(), session);
                }
                Err(err) => {
                    self.failed.insert(key, Instant::now() + RETRY_AFTER);
                    return Err(err);
                }
            }
        }
        Ok(self
            .sessions
            .get_mut(&key)
            .expect("session was just checked or inserted"))
    }
}

pub async fn token_and_signature(
    sessions: &mut TitleSessions,
    client: &reqwest::Client,
    tokens: &Arc<TokenManager>,
    req: TokenAndSignatureRequest,
) -> Result<TokenAndSignatureResponse, String> {
    let headers = BASE64_STANDARD
        .decode(req.headers.trim())
        .map_err(|err| format!("Invalid Headers: {err}"))?;
    let body = BASE64_STANDARD
        .decode(req.body.trim())
        .map_err(|err| format!("Invalid Body: {err}"))?;

    let session = sessions
        .session(client, tokens, &req.client_id, req.title_id)
        .await?;
    let key = session.key.clone();
    let token = session
        .xsts_token(&req.relying_party, req.force_refresh)
        .await?;
    let claim = |name: &str| {
        token
            .display_claims
            .as_ref()
            .and_then(|claims| claims.xui.first())
            .and_then(|claims| claims.get(name))
            .cloned()
    };
    let user_hash = claim("uhs").ok_or("The XSTS token has no user hash")?;
    let xuid = claim("xid").unwrap_or_default();
    let authorization = format!("XBL3.0 x={user_hash};{}", token.token);
    let expiry = token.not_after.timestamp();

    let signature = sign(
        &key,
        &req.method,
        &req.path_and_query,
        &authorization,
        &headers,
        &body,
    )?;
    Ok(TokenAndSignatureResponse {
        token: authorization,
        signature,
        xuid,
        expiry,
    })
}

fn sign(
    key: &p256::SecretKey,
    method: &str,
    path_and_query: &str,
    authorization: &str,
    headers: &[u8],
    body: &[u8],
) -> Result<String, String> {
    let now = Utc::now();
    let filetime = (now.timestamp() + FILETIME_UNIX_OFFSET) * 10_000_000
        + i64::from(now.timestamp_subsec_nanos() / 100);
    let version = SIGNATURE_VERSION.to_be_bytes();
    let filetime = filetime.to_be_bytes();

    let mut hasher = Sha256::new();
    hasher.update(version);
    hasher.update([0]);
    hasher.update(filetime);
    hasher.update([0]);
    hasher.update(method.to_ascii_uppercase());
    hasher.update([0]);
    hasher.update(path_and_query);
    hasher.update([0]);
    hasher.update(authorization);
    hasher.update([0]);
    hasher.update(headers);
    hasher.update(&body[..body.len().min(MAX_BODY_BYTES)]);
    hasher.update([0]);
    let digest = hasher.finalize();

    let signing_key = SigningKey::from(key.clone());
    let signature: Signature = signing_key
        .sign_prehash(&digest)
        .map_err(|err| format!("Signing failed: {err}"))?;

    let mut raw = Vec::with_capacity(76);
    raw.extend_from_slice(&version);
    raw.extend_from_slice(&filetime);
    raw.extend_from_slice(&signature.to_bytes());
    Ok(BASE64_STANDARD.encode(raw))
}

#[cfg(test)]
mod tests {
    use p256::ecdsa::VerifyingKey;
    use p256::ecdsa::signature::hazmat::PrehashVerifier;

    use super::*;

    #[test]
    fn signature_covers_xgameruntime_layout() {
        let key = p256::SecretKey::random(&mut p256::elliptic_curve::rand_core::OsRng);
        let headers = b"en-US\0application/json\0";
        let body = br#"{"a":1}"#;
        let signature = sign(&key, "post", "/p?q=1", "XBL3.0 x=1;t", headers, body).unwrap();
        let raw = BASE64_STANDARD.decode(&signature).unwrap();
        assert_eq!(signature.len(), 104);
        assert_eq!(raw.len(), 76);
        assert_eq!(&raw[..4], &[0, 0, 0, 1]);

        let mut data = Vec::new();
        data.extend_from_slice(&raw[..4]);
        data.push(0);
        data.extend_from_slice(&raw[4..12]);
        data.push(0);
        data.extend_from_slice(b"POST\0/p?q=1\0XBL3.0 x=1;t\0");
        data.extend_from_slice(headers);
        data.extend_from_slice(body);
        data.push(0);
        let digest = Sha256::digest(&data);

        let signature = Signature::from_slice(&raw[12..]).unwrap();
        VerifyingKey::from(key.public_key())
            .verify_prehash(&digest, &signature)
            .unwrap();
    }

    #[test]
    fn signature_covers_at_most_max_body_bytes() {
        let key = p256::SecretKey::random(&mut p256::elliptic_curve::rand_core::OsRng);
        let body = vec![b'x'; MAX_BODY_BYTES + 10];
        let raw = BASE64_STANDARD
            .decode(sign(&key, "PUT", "/", "a", b"", &body).unwrap())
            .unwrap();

        let mut data = Vec::new();
        data.extend_from_slice(&raw[..4]);
        data.push(0);
        data.extend_from_slice(&raw[4..12]);
        data.push(0);
        data.extend_from_slice(b"PUT\0/\0a\0");
        data.extend_from_slice(&body[..MAX_BODY_BYTES]);
        data.push(0);

        let signature = Signature::from_slice(&raw[12..]).unwrap();
        VerifyingKey::from(key.public_key())
            .verify_prehash(&Sha256::digest(&data), &signature)
            .unwrap();
    }
}
