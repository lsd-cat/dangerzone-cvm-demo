//! Let's Encrypt certificate for the measured `dz.domain=`, via HTTP-01.
//!
//! The account key, certificate key and certificate exist only in this boot's
//! RAM. The TLS identity is not part of the trust argument (the client checks
//! the SEV-SNP report and encrypts to the attested HPKE key); TLS is here
//! because browsers only expose WebCrypto on HTTPS pages.
//! shortcut: no renewal (certs last 90 days), reboot the VM to get a new one.

use anyhow::{anyhow, bail, Result};
use instant_acme::{
    Account, AuthorizationStatus, ChallengeType, Identifier, LetsEncrypt, NewAccount, NewOrder,
    OrderStatus, RetryPolicy,
};
use std::collections::HashMap;
use std::sync::Mutex;

/// HTTP-01 tokens currently being validated: token -> key authorization.
pub type Tokens = Mutex<HashMap<String, String>>;

/// The one root the ACME client trusts to reach the Let's Encrypt API.
const CA_ROOT: &str = "/dzbin/isrg-root-x1.pem";

/// Returns (certificate chain PEM, private key PEM). Let's Encrypt allows 5
/// certificates a week for the same set of names; every boot needs one, so when
/// that limit is hit, retry with an extra random subdomain (a new set). This
/// needs `*.<domain>` to resolve to the VM.
pub fn obtain(domain: &str, tokens: &Tokens) -> Result<(String, String)> {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    match rt.block_on(obtain_async(&[domain.to_owned()], tokens)) {
        Err(e) if format!("{e:?}").contains("rateLimited") => {
            let extra = format!("b{}.{domain}", random_label());
            crate::sys::log_remote(&format!("acme: rate-limited for {domain}; retrying with {extra}"));
            rt.block_on(obtain_async(&[domain.to_owned(), extra], tokens))
        }
        r => r,
    }
}

/// 10 hex characters; unique per boot, not secret.
fn random_label() -> String {
    use sha2::{Digest, Sha256};
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    let seed = format!("{}:{}:{:p}", t.as_nanos(), std::process::id(), &t);
    Sha256::digest(seed.as_bytes())[..5].iter().map(|b| format!("{b:02x}")).collect()
}

async fn obtain_async(names: &[String], tokens: &Tokens) -> Result<(String, String)> {
    let dir = LetsEncrypt::Production;
    let (account, _) = Account::builder_with_root(CA_ROOT)?
        .create(
            &NewAccount { contact: &[], terms_of_service_agreed: true, only_return_existing: false },
            dir.url().to_owned(),
            None,
        )
        .await?;

    let ids: Vec<Identifier> = names.iter().map(|n| Identifier::Dns(n.clone())).collect();
    let domain = names.join(", ");
    let mut order = account.new_order(&NewOrder::new(&ids)).await?;
    let mut authzs = order.authorizations();
    while let Some(authz) = authzs.next().await {
        let mut authz = authz?;
        match authz.status {
            AuthorizationStatus::Pending => {}
            AuthorizationStatus::Valid => continue,
            s => bail!("authorization in state {s:?}"),
        }
        let mut ch = authz
            .challenge(ChallengeType::Http01)
            .ok_or_else(|| anyhow!("no http-01 challenge offered"))?;
        tokens.lock().unwrap().insert(ch.token.clone(), ch.key_authorization().as_str().to_owned());
        ch.set_ready().await?;
    }

    let status = order.poll_ready(&RetryPolicy::default()).await?;
    tokens.lock().unwrap().clear();
    if status != OrderStatus::Ready {
        bail!("order not ready: {status:?} (does {domain} resolve to this VM, port 80 open?)");
    }
    let key_pem = order.finalize().await?;
    let chain_pem = order.poll_certificate(&RetryPolicy::default()).await?;
    Ok((chain_pem, key_pem))
}

#[cfg(test)]
mod tests {
    #[test]
    fn random_label_is_short_hex_and_varies() {
        let a = super::random_label();
        assert_eq!(a.len(), 10);
        assert!(a.bytes().all(|c| c.is_ascii_hexdigit()));
        std::thread::sleep(std::time::Duration::from_millis(2));
        assert_ne!(a, super::random_label());
    }
}
