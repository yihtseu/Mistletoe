use crate::{Error, PeerId, Result, ServiceId};
use std::collections::HashSet;
#[derive(Clone, Debug, Default)]
pub enum AccessPolicy {
    #[default]
    Deny,
    Public,
    Peers(HashSet<PeerId>),
    Trust {
        view: journal::trust::TrustView,
        requirement: crate::protocol::TrustRequirement,
    },
    TrustAny {
        view: journal::trust::TrustView,
        requirements: Vec<crate::protocol::TrustRequirement>,
    },
}
impl AccessPolicy {
    pub fn authorize(&self, peer: PeerId, audience: PeerId, service: ServiceId) -> Result<()> {
        match self {
            Self::Public => Ok(()),
            Self::Peers(peers) if peers.contains(&peer) => Ok(()),
            Self::Trust { .. } | Self::TrustAny { .. } => {
                self.authorize_member(peer, audience, service).map(|_| ())
            }
            _ => Err(Error::Denied),
        }
    }

    pub fn authorize_member(
        &self,
        peer: PeerId,
        audience: PeerId,
        service: ServiceId,
    ) -> Result<String> {
        match self {
            Self::Trust { view, requirement } => view.authorize(
                &peer.to_string(),
                &audience.to_string(),
                &service.to_string(),
                requirement,
            ),
            Self::TrustAny { view, requirements } => {
                for requirement in requirements {
                    match view.authorize(
                        &peer.to_string(),
                        &audience.to_string(),
                        &service.to_string(),
                        requirement,
                    ) {
                        Ok(member) => return Ok(member),
                        Err(Error::AuthorityUnavailable) => {
                            return Err(Error::AuthorityUnavailable);
                        }
                        Err(_) => {}
                    }
                }
                Err(Error::Denied)
            }
            _ => Err(Error::Denied),
        }
    }
}
