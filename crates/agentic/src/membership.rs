//! One voter's signed answer for a device at a known identity head.
//! For discovery only. Authorization always reads the current local TrustView.
use crate::{Error, Result, bridge::Bridge, server::Runtime};
use protocol::TrustCheckpoint;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct Lookup {
    pub device: String,
}

pub(crate) fn schema() -> Result<Value> {
    serde_json::to_value(schemars::schema_for!(Lookup)).map_err(Error::protocol)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Query {
    device: String,
    challenge: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Answer {
    device: String,
    challenge: String,
    member: Option<String>,
    checkpoint: TrustCheckpoint,
}

impl Answer {
    fn bytes(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(&("mistletoe/device-lookup/v1", self)).map_err(Error::protocol)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Signed {
    answer: Answer,
    #[serde(with = "protocol::base64_pad")]
    key: Vec<u8>,
    #[serde(with = "protocol::base64_pad")]
    signature: Vec<u8>,
}

pub(crate) fn query_schema() -> Value {
    serde_json::json!({"type":"object","properties":{"device":{"type":"string"},"challenge":{"type":"string"}},"required":["device","challenge"],"additionalProperties":false})
}

pub(crate) fn lookup(runtime: &Runtime, input: Value) -> Result<Value> {
    let Query { device, challenge } = serde_json::from_value(input).map_err(Error::protocol)?;
    device
        .parse::<identity::PeerId>()
        .map_err(Error::protocol)?;
    uuid::Uuid::parse_str(&challenge).map_err(Error::protocol)?;
    let trust = runtime.federation.trust_view().state()?;
    let answer = Answer {
        member: trust.member_for_device(&device).map(str::to_owned),
        device,
        challenge,
        checkpoint: trust.checkpoint().clone(),
    };
    serde_json::to_value(Signed {
        signature: runtime.key.sign(&answer.bytes()?)?,
        key: runtime.key.public_key().to_bytes(),
        answer,
    })
    .map_err(Error::protocol)
}

impl Bridge {
    /// An unknown or revoked device returns None. A different identity head
    /// requires refreshing the trusted checkpoint first.
    pub async fn member_at(
        &self,
        device: &str,
        checkpoint: &TrustCheckpoint,
    ) -> Result<Option<String>> {
        let challenge = uuid::Uuid::new_v4().to_string();
        let raw = self
            .call(
                "identity_lookup",
                serde_json::json!({"device":device,"challenge":challenge}),
            )
            .await?;
        let Signed {
            answer,
            key,
            signature,
        } = serde_json::from_value(raw).map_err(Error::protocol)?;
        identity::verify_device_signature(
            &self.config.node_peer,
            &key,
            &answer.bytes()?,
            &signature,
        )?;
        if answer.device != device
            || answer.challenge != challenge
            || answer.checkpoint != *checkpoint
            || checkpoint.genesis != self.config.manifest.genesis_pin
        {
            return Err(Error::Conflict);
        }
        Ok(answer.member)
    }
}
