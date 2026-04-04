use std::{collections::HashMap, future::Future, pin::Pin};

use crate::{Error, error::Result};
use zenoh::key_expr::OwnedKeyExpr;

/// Application-visible data extracted from a join request before admission.
///
/// The membership service builds this from the requested key expression, the
/// joining member's MLS `KeyPackage`, and the opaque authentication payload
/// supplied by the joiner.
pub struct JoinContext {
    /// MLS-enabled key expression the device wants to join.
    pub key_expr: OwnedKeyExpr,
    /// Serialized MLS credential identity extracted from the joiner's leaf node.
    pub credential_identity: Vec<u8>,
    /// MLS signature public key that will authenticate this member's messages.
    pub signature_key: Vec<u8>,
    /// SHA-256 hash of the serialized MLS `KeyPackage` sent in the join request.
    pub key_package_hash: [u8; 32],
    /// Opaque application authentication data carried alongside the join.
    pub auth_data: Vec<u8>,
}

/// Application hook for authorizing MLS joins.
///
/// Implementations can validate `auth_data`, consult a device registry, enforce
/// per-topic policy, or call an external identity service.
pub trait AuthenticationService: Send + Sync {
    fn authenticate_join<'a>(
        &'a self,
        context: &'a JoinContext,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>>;
}

fn format_auth_data(auth_data: &[u8]) -> String {
    String::from_utf8_lossy(auth_data).into_owned()
}

/// An authentication service that accepts every join request.
#[derive(Debug, Default, Clone, Copy)]
pub struct AllowAllAuthenticationService;

impl AuthenticationService for AllowAllAuthenticationService {
    fn authenticate_join<'a>(
        &'a self,
        _context: &'a JoinContext,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }
}

/// An authentication service that admits only configured auth data per key expression.
#[derive(Debug, Default, Clone)]
pub struct AllowListAuthenticationService {
    allowed: HashMap<OwnedKeyExpr, Vec<Vec<u8>>>,
}

impl AllowListAuthenticationService {
    pub fn new(allowed: HashMap<OwnedKeyExpr, Vec<Vec<u8>>>) -> Self {
        Self { allowed }
    }

    pub fn insert(&mut self, key_expr: OwnedKeyExpr, auth_values: Vec<Vec<u8>>) {
        self.allowed.insert(key_expr, auth_values);
    }
}

impl AuthenticationService for AllowListAuthenticationService {
    fn authenticate_join<'a>(
        &'a self,
        context: &'a JoinContext,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>> {
        Box::pin(async move {
            let allowed = self.allowed.get(&context.key_expr).ok_or_else(|| {
                Error::AuthorizationDenied(format!(
                    "no allow-list configured for {}",
                    context.key_expr
                ))
            })?;

            if allowed
                .iter()
                .any(|auth_data| auth_data.as_slice() == context.auth_data.as_slice())
            {
                Ok(())
            } else {
                Err(Error::AuthorizationDenied(format!(
                    "auth data '{}' is not allowed to join {}",
                    format_auth_data(&context.auth_data),
                    context.key_expr
                )))
            }
        })
    }
}
