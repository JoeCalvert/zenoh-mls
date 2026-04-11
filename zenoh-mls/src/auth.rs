use std::{collections::HashMap, future::Future, pin::Pin};

use crate::{Error, error::Result};
use zenoh::key_expr::OwnedKeyExpr;

/// Application-visible data extracted from a membership request before admission.
///
/// The membership service builds this from the requested key expression, the
/// actor's MLS credential material, the requested operation, and any opaque
/// authentication payload supplied by the caller.
pub struct AuthContext {
    /// MLS-enabled key expression the actor wants to operate on.
    pub key_expr: OwnedKeyExpr,
    /// Serialized MLS credential identity for the actor.
    pub credential_identity: Vec<u8>,
    /// MLS signature public key that authenticates this actor's messages.
    pub signature_key: Vec<u8>,
    /// SHA-256 hash of the serialized MLS `KeyPackage` sent in a join request.
    pub key_package_hash: Option<[u8; 32]>,
    /// Opaque application authentication data carried alongside the join.
    pub auth_data: Vec<u8>,
    /// Operation to be authorized.
    pub operation: AuthOperation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthOperation {
    Join,
    Remove,
}

/// Application hook for authorizing MLS membership operations.
///
/// Implementations can validate `auth_data`, consult a device registry,
/// enforce per-topic policy, or call an external identity service.
pub trait AuthService: Send + Sync {
    fn authorize<'a>(
        &'a self,
        context: &'a AuthContext,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>>;
}

/// An authentication service that accepts every membership request.
#[derive(Debug, Default, Clone, Copy)]
pub struct AllowAllAuthService;

impl AuthService for AllowAllAuthService {
    fn authorize<'a>(
        &'a self,
        _context: &'a AuthContext,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }
}

/// An authentication service that admits configured identities per key expression and operation.
#[derive(Debug, Default, Clone)]
pub struct AllowListAuthService {
    allowed: HashMap<OwnedKeyExpr, Vec<(Vec<u8>, AuthOperation)>>,
}

impl AllowListAuthService {
    pub fn new(allowed: HashMap<OwnedKeyExpr, Vec<(Vec<u8>, AuthOperation)>>) -> Self {
        Self { allowed }
    }

    pub fn insert(
        &mut self,
        key_expr: OwnedKeyExpr,
        auth_values: Vec<Vec<u8>>,
        operation: AuthOperation,
    ) {
        self.allowed.entry(key_expr).or_default().extend(
            auth_values
                .into_iter()
                .map(|auth_value| (auth_value, operation)),
        );
    }
}

impl AuthService for AllowListAuthService {
    fn authorize<'a>(
        &'a self,
        context: &'a AuthContext,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>> {
        Box::pin(async move {
            let allowed = self.allowed.get(&context.key_expr).ok_or_else(|| {
                Error::AuthorizationDenied(format!(
                    "no allow-list configured for {}",
                    context.key_expr
                ))
            })?;

            if allowed.iter().any(|(identity, operation)| {
                identity.as_slice() == context.credential_identity.as_slice()
                    && *operation == context.operation
            }) {
                Ok(())
            } else {
                Err(Error::AuthorizationDenied(format!(
                    "identity '{}' is not allowed to {:?} on {}",
                    String::from_utf8_lossy(&context.credential_identity),
                    context.operation,
                    context.key_expr
                )))
            }
        })
    }
}
