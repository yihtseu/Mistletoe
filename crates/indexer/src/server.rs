//! Read-only HTTP API over a shared [`Index`]: artifact search, per-artifact
//! detail with lineage and consensus matrix, and public badges as SVG or
//! JSON. Every endpoint only takes a read lock on the index; nothing mutates
//! state.
use crate::{ArtifactView, Error, Index, Query, badge_svg};
use axum::{
    Json, Router,
    extract::{Path, Query as UrlQuery, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use serde::Serialize;
use state::research::{ArtifactId, VerificationStatus, VerifierProfile};
use std::sync::{Arc, RwLock, RwLockReadGuard};

/// Build the read-only router over `index`.
pub fn router(index: Arc<RwLock<Index>>) -> Router {
    Router::new()
        .route("/artifacts", get(list_artifacts))
        .route("/artifacts/{id}", get(get_artifact))
        .route("/artifacts/{id}/badge", get(get_badge_svg))
        .route("/artifacts/{id}/badge.json", get(get_badge_json))
        .with_state(index)
}

fn lock(index: &Arc<RwLock<Index>>) -> Result<RwLockReadGuard<'_, Index>, StatusCode> {
    index.read().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

#[derive(Serialize)]
struct ArtifactDetail<'a> {
    #[serde(flatten)]
    view: &'a ArtifactView,
    lineage: Vec<ArtifactId>,
    consensus_matrix: Vec<(VerifierProfile, VerificationStatus)>,
}

async fn list_artifacts(
    State(index): State<Arc<RwLock<Index>>>,
    UrlQuery(query): UrlQuery<Query>,
) -> Result<Json<Vec<ArtifactView>>, StatusCode> {
    let index = index
        .read()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(index.query(&query)))
}

async fn get_artifact(
    State(index): State<Arc<RwLock<Index>>>,
    Path(id): Path<ArtifactId>,
) -> Response {
    let index = match lock(&index) {
        Ok(index) => index,
        Err(response) => return response.into_response(),
    };
    let detail = index.view(&id).and_then(|view| {
        Ok(ArtifactDetail {
            view,
            lineage: index.lineage(&id)?,
            consensus_matrix: index.consensus_matrix(&id)?,
        })
    });
    match detail {
        Ok(detail) => Json(detail).into_response(),
        Err(Error::NotFound(_)) => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn get_badge_svg(
    State(index): State<Arc<RwLock<Index>>>,
    Path(id): Path<ArtifactId>,
) -> Response {
    let index = match lock(&index) {
        Ok(index) => index,
        Err(response) => return response.into_response(),
    };
    match index.badge(&id) {
        Ok(badge) => ([(header::CONTENT_TYPE, "image/svg+xml")], badge_svg(&badge)).into_response(),
        Err(Error::NotFound(_)) => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn get_badge_json(
    State(index): State<Arc<RwLock<Index>>>,
    Path(id): Path<ArtifactId>,
) -> Response {
    let index = match lock(&index) {
        Ok(index) => index,
        Err(response) => return response.into_response(),
    };
    match index.badge(&id) {
        Ok(badge) => Json(badge).into_response(),
        Err(Error::NotFound(_)) => StatusCode::NOT_FOUND.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::router;
    use crate::{Index, fixtures};
    use serde_json::Value;
    use std::sync::{Arc, RwLock};

    struct RawResponse {
        status: u16,
        head: String,
        body: String,
    }

    fn parse_response(raw: &str) -> RawResponse {
        let (head, body) = raw.split_once("\r\n\r\n").expect("header terminator");
        let status = head
            .lines()
            .next()
            .expect("status line")
            .split_whitespace()
            .nth(1)
            .expect("status code")
            .parse::<u16>()
            .expect("numeric status");
        RawResponse {
            status,
            head: head.to_string(),
            body: body.to_string(),
        }
    }

    async fn serve(index: Index) -> String {
        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        std_listener.set_nonblocking(true).expect("nonblocking");
        let address = std_listener.local_addr().expect("address");
        let listener = tokio::net::TcpListener::from_std(std_listener).expect("tokio listener");
        tokio::spawn(async move {
            axum::serve(listener, router(Arc::new(RwLock::new(index))))
                .await
                .expect("serve");
        });
        format!("http://{address}")
    }

    async fn get(base: &str, path_and_query: &str) -> RawResponse {
        let host = base.trim_start_matches("http://").to_string();
        let target = path_and_query.to_string();
        let raw = tokio::task::spawn_blocking(move || {
            use std::io::{Read, Write};
            let mut stream = std::net::TcpStream::connect(host.as_str()).expect("connect");
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(10)))
                .expect("timeout");
            write!(
                stream,
                "GET {target} HTTP/1.1\r\nhost: {host}\r\nconnection: close\r\n\r\n"
            )
            .expect("write request");
            let mut response = String::new();
            stream.read_to_string(&mut response).expect("read response");
            response
        })
        .await
        .expect("join client");
        parse_response(&raw)
    }

    fn id_list(body: &str) -> Vec<String> {
        let value: Value = serde_json::from_str(body).expect("json array");
        value
            .as_array()
            .expect("array body")
            .iter()
            .map(|entry| {
                entry["artifact"]["artifact_id"]
                    .as_str()
                    .expect("artifact id")
                    .to_string()
            })
            .collect()
    }

    #[tokio::test]
    async fn router_serves_all_read_only_endpoints() {
        let base = serve(Index::from_snapshot(&fixtures::sample_state())).await;

        let all = get(&base, "/artifacts").await;
        assert_eq!(all.status, 200);
        assert_eq!(
            id_list(&all.body),
            [
                "code-solver",
                "dataset-samples",
                "experiment-replication",
                "proof-pythagoras",
                "spec-geometry",
            ]
        );

        let by_kind = get(&base, "/artifacts?kind=proof_module").await;
        assert_eq!(by_kind.status, 200);
        assert_eq!(id_list(&by_kind.body), ["proof-pythagoras"]);

        let by_consensus = get(&base, "/artifacts?consensus=verified").await;
        assert_eq!(by_consensus.status, 200);
        assert_eq!(
            id_list(&by_consensus.body),
            ["dataset-samples", "proof-pythagoras"]
        );

        let filtered = get(&base, "/artifacts?kind=dataset&consensus=uncertain").await;
        assert_eq!(filtered.status, 200);
        assert_eq!(id_list(&filtered.body), Vec::<String>::new());

        let detail = get(&base, "/artifacts/proof-pythagoras").await;
        assert_eq!(detail.status, 200);
        let value: Value = serde_json::from_str(&detail.body).expect("detail json");
        assert_eq!(value["artifact"]["artifact_id"], "proof-pythagoras");
        assert_eq!(value["consensus"], "verified");
        assert_eq!(value["attribution"], Value::Null);
        assert_eq!(
            value["lineage"]
                .as_array()
                .expect("lineage array")
                .iter()
                .map(|entry| entry.as_str().expect("lineage id"))
                .collect::<Vec<_>>(),
            ["spec-geometry", "proof-pythagoras"]
        );
        let matrix = value["consensus_matrix"].as_array().expect("matrix array");
        assert_eq!(matrix.len(), 2);
        assert_eq!(matrix[0][0]["verifier_id"], "verifier-lean-a");
        assert_eq!(matrix[0][1], "verified");
        assert_eq!(matrix[1][0]["toolchain_version"], "4.36.0");
        assert_eq!(value["receipts"].as_object().expect("receipts").len(), 2);

        let svg = get(&base, "/artifacts/proof-pythagoras/badge").await;
        assert_eq!(svg.status, 200);
        assert!(svg.head.to_lowercase().contains("image/svg+xml"));
        assert!(svg.body.starts_with("<svg xmlns="));
        assert!(svg.body.contains("proof-pythagoras"));
        assert!(svg.body.contains("verified · 2 verifiers"));

        let badge = get(&base, "/artifacts/proof-pythagoras/badge.json").await;
        assert_eq!(badge.status, 200);
        let value: Value = serde_json::from_str(&badge.body).expect("badge json");
        assert_eq!(value["artifact_id"], "proof-pythagoras");
        assert_eq!(
            value["toolchain_matrix"].as_array().expect("toolchains"),
            &[
                serde_json::json!(["lean", "4.35.0"]),
                serde_json::json!(["lean", "4.36.0"]),
            ]
        );
        assert_eq!(value["verifiers"].as_array().expect("verifiers").len(), 2);
        assert_eq!(value["attribution"], Value::Null);
        let disclosed = get(&base, "/artifacts/dataset-samples/badge.json").await;
        assert_eq!(disclosed.status, 200);
        let value: Value = serde_json::from_str(&disclosed.body).expect("badge json");
        assert_eq!(value["attribution"], "dr-kim");
    }

    #[tokio::test]
    async fn router_returns_404_for_unknown_artifacts_and_400_for_bad_filters() {
        let base = serve(Index::from_snapshot(&fixtures::sample_state())).await;
        for path in [
            "/artifacts/missing",
            "/artifacts/missing/badge",
            "/artifacts/missing/badge.json",
        ] {
            let response = get(&base, path).await;
            assert_eq!(response.status, 404, "path: {path}");
        }
        let bad_kind = get(&base, "/artifacts?kind=nonsense").await;
        assert_eq!(bad_kind.status, 400);
        let bad_consensus = get(&base, "/artifacts?consensus=maybe").await;
        assert_eq!(bad_consensus.status, 400);
    }
}
