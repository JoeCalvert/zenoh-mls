use std::collections::HashMap;

use tokio::sync::RwLock;
use zenoh::key_expr::OwnedKeyExpr;

use crate::mls::group::ZenohMlsGroup;

pub(crate) struct GroupRegistry {
    groups: RwLock<HashMap<OwnedKeyExpr, ZenohMlsGroup>>,
}

impl GroupRegistry {
    pub(crate) fn new() -> Self {
        Self {
            groups: RwLock::new(HashMap::new()),
        }
    }

    pub(crate) async fn get(&self, key_expr: &OwnedKeyExpr) -> Option<ZenohMlsGroup> {
        let groups = self.groups.read().await;
        groups.get(key_expr).cloned()
    }

    pub(crate) async fn insert(&self, key_expr: OwnedKeyExpr, group: ZenohMlsGroup) {
        let mut groups = self.groups.write().await;
        groups.insert(key_expr, group);
    }

    pub(crate) async fn remove(&self, key_expr: &OwnedKeyExpr) -> Option<ZenohMlsGroup> {
        let mut groups = self.groups.write().await;
        groups.remove(key_expr)
    }
}
