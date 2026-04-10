use zenoh::key_expr::OwnedKeyExpr;

use crate::{Error, Result};

#[derive(Clone)]
pub(crate) struct MlsKeyExpr<'a> {
    base: &'a OwnedKeyExpr,
}

impl<'a> MlsKeyExpr<'a> {
    /// Creates a key-expression helper rooted at the MLS group base path.
    pub fn new(key_expr: &OwnedKeyExpr) -> MlsKeyExpr<'_> {
        MlsKeyExpr { base: key_expr }
    }

    /// Returns the key expression used to publish live MLS commits.
    pub(crate) fn commits(&self) -> Result<OwnedKeyExpr> {
        let key_expr = format!("{}/mls/commits", self.base.as_str());
        key_expr
            .clone()
            .try_into()
            .map_err(|source| Error::ZenohInvalidKeyExpression { key_expr, source })
    }

    /// Returns the key expression used to query stored commit history.
    pub(crate) fn commit_history(&self) -> Result<OwnedKeyExpr> {
        let key_expr = format!("{}/mls/commit_history", self.base.as_str());
        key_expr
            .clone()
            .try_into()
            .map_err(|source| Error::ZenohInvalidKeyExpression { key_expr, source })
    }

    /// Returns the key expression used for membership join requests.
    pub(crate) fn join(&self) -> Result<OwnedKeyExpr> {
        let key_expr = format!("{}/mls/join", self.base.as_str());
        key_expr
            .clone()
            .try_into()
            .map_err(|source| Error::ZenohInvalidKeyExpression { key_expr, source })
    }

    /// Returns the key expression used for membership leave requests.
    pub(crate) fn leave(&self) -> Result<OwnedKeyExpr> {
        let key_expr = format!("{}/mls/leave", self.base.as_str());
        key_expr
            .clone()
            .try_into()
            .map_err(|source| Error::ZenohInvalidKeyExpression { key_expr, source })
    }

    /// Returns the key expression used for self-update membership requests.
    pub(crate) fn update(&self) -> Result<OwnedKeyExpr> {
        let key_expr = format!("{}/mls/update", self.base.as_str());
        key_expr
            .clone()
            .try_into()
            .map_err(|source| Error::ZenohInvalidKeyExpression { key_expr, source })
    }
}
