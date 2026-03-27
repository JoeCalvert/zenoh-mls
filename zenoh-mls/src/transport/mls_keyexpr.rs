use zenoh::key_expr::OwnedKeyExpr;

use crate::{Error, Result};

pub(crate) struct MlsKeyExpr<'a> {
    base: &'a OwnedKeyExpr,
}

impl<'a> MlsKeyExpr<'a> {
    pub fn new(key_expr: &OwnedKeyExpr) -> MlsKeyExpr {
        MlsKeyExpr { base: key_expr }
    }
    
    pub(crate) fn commits(&self) -> Result<OwnedKeyExpr> {
        let key_expr = format!("{}/mls/commits", self.base.as_str());
        key_expr
            .clone()
            .try_into()
            .map_err(|source| Error::ZenohInvalidKeyExpression { key_expr, source })
    }
    
    pub(crate) fn join(&self) -> Result<OwnedKeyExpr> {
        let key_expr = format!("{}/mls/join", self.base.as_str());
        key_expr
            .clone()
            .try_into()
            .map_err(|source| Error::ZenohInvalidKeyExpression { key_expr, source })
    }
    
    pub(crate) fn welcome(&self) -> Result<OwnedKeyExpr> {
        let key_expr = format!("{}/mls/welcome", self.base.as_str());
        key_expr
            .clone()
            .try_into()
            .map_err(|source| Error::ZenohInvalidKeyExpression { key_expr, source })
    }
}
