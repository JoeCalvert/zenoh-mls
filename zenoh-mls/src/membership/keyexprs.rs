use zenoh::key_expr::OwnedKeyExpr;

use crate::{Error, Result};

const COMMITS: &str = "commits";
const COMMIT_HISTORY: &str = "commits/history";
const MEMBERSHIP: &str = "membership";

#[derive(Clone)]
pub(crate) struct MlsKeyExpr<'a> {
    base: &'a OwnedKeyExpr,
}

impl<'a> MlsKeyExpr<'a> {
    /// Creates a key-expression helper rooted at the MLS group base path.
    pub fn new(key_expr: &OwnedKeyExpr) -> MlsKeyExpr<'_> {
        MlsKeyExpr { base: key_expr }
    }

    fn mls_endpoint(&self, endpoint: &str) -> Result<OwnedKeyExpr> {
        let key_expr = format!("{}/mls/{endpoint}", self.base.as_str());
        key_expr
            .clone()
            .try_into()
            .map_err(|source| Error::ZenohInvalidKeyExpression { key_expr, source })
    }

    /// Returns the key expression used to publish live MLS commits.
    pub(crate) fn commits(&self) -> Result<OwnedKeyExpr> {
        self.mls_endpoint(COMMITS)
    }

    /// Returns the key expression used to query stored commit history.
    pub(crate) fn commit_history(&self) -> Result<OwnedKeyExpr> {
        self.mls_endpoint(COMMIT_HISTORY)
    }

    /// Returns the key expression used for membership operations (join, update, leave, remove).
    pub(crate) fn membership(&self) -> Result<OwnedKeyExpr> {
        self.mls_endpoint(MEMBERSHIP)
    }
}
