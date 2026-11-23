//! Phase 4b public verification badges: the exact compilers, proof kernels,
//! and independent nodes that signed off on an artifact, plus a
//! deterministic shields-style SVG rendering.
use crate::{Index, Result};
use serde::Serialize;
use state::research::{ArtifactId, ArtifactKind, Consensus, VerifierId};
use std::collections::BTreeSet;

/// Public, verifiable summary of who signed off on an artifact. Every field
/// is derived from the replicated [`state::research::ArtifactRecord`]; the
/// badge never claims more than the receipts show.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct Badge {
    pub artifact_id: ArtifactId,
    pub kind: ArtifactKind,
    pub consensus: Consensus,
    /// Distinct `(toolchain name, toolchain version)` pairs across all
    /// receipts, sorted; the exact compiler/proof-kernel matrix.
    pub toolchain_matrix: Vec<(String, String)>,
    /// Independent verifier nodes that filed a receipt, sorted by id.
    pub verifiers: Vec<VerifierId>,
    /// Evidence digests committed by the verifiers, sorted and deduplicated.
    pub evidence: Vec<String>,
    /// Disclosed author; `None` while authorship stays anonymous.
    pub attribution: Option<String>,
}

impl Index {
    /// Build the public badge for one artifact.
    pub fn badge(&self, id: &ArtifactId) -> Result<Badge> {
        let view = self.view(id)?;
        let toolchain_matrix: BTreeSet<(String, String)> = view
            .receipts
            .values()
            .map(|receipt| {
                (
                    receipt.verifier_profile.toolchain_name.clone(),
                    receipt.verifier_profile.toolchain_version.clone(),
                )
            })
            .collect();
        let evidence: BTreeSet<String> = view
            .receipts
            .values()
            .map(|receipt| receipt.evidence_digest.clone())
            .collect();
        Ok(Badge {
            artifact_id: view.artifact.artifact_id.clone(),
            kind: view.artifact.kind,
            consensus: view.consensus,
            toolchain_matrix: toolchain_matrix.into_iter().collect(),
            verifiers: view.receipts.keys().cloned().collect(),
            evidence: evidence.into_iter().collect(),
            attribution: view
                .attribution
                .as_ref()
                .map(|attribution| attribution.author.clone()),
        })
    }
}

fn escape_xml(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&apos;"),
            _ => escaped.push(character),
        }
    }
    escaped
}

/// Approximate shields.io text width: 7px per glyph at 11px Verdana plus
/// padding. Deterministic, so identical badges render byte-identical SVG.
fn text_width(text: &str) -> usize {
    text.chars().count() * 7 + 10
}

fn consensus_label(consensus: Consensus) -> &'static str {
    match consensus {
        Consensus::Unverified => "unverified",
        Consensus::Verified => "verified",
        Consensus::Failed => "failed",
        Consensus::Uncertain => "uncertain",
    }
}

fn consensus_color(consensus: Consensus) -> &'static str {
    match consensus {
        Consensus::Verified => "#4c1",
        Consensus::Failed => "#e05d44",
        Consensus::Uncertain => "#fe7d37",
        Consensus::Unverified => "#9f9f9f",
    }
}

/// Render a small shields-style SVG badge: the artifact id as the label and
/// the consensus plus a compact verifier count as the status. All text is
/// XML-escaped and every measurement derives from character counts, so the
/// output is a deterministic function of the badge.
pub fn badge_svg(badge: &Badge) -> String {
    let status = format!(
        "{} · {} verifiers",
        consensus_label(badge.consensus),
        badge.verifiers.len()
    );
    let label = escape_xml(&badge.artifact_id.0);
    let status = escape_xml(&status);
    let label_width = text_width(&badge.artifact_id.0);
    let status_width = text_width(&status);
    let total = label_width + status_width;
    let label_center = label_width * 5 + 10;
    let status_center = label_width * 10 + status_width * 5 + 10;
    let color = consensus_color(badge.consensus);
    format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" width="{total}" height="20" role="img" aria-label="{label}: {status}">
<title>{label}: {status}</title>
<linearGradient id="a" x1="0" y1="0" x2="0" y2="1">
<stop offset="0" stop-color="#fff" stop-opacity=".7"/>
<stop offset=".1" stop-color="#fff" stop-opacity=".1"/>
<stop offset=".9" stop-color="#000" stop-opacity=".1"/>
<stop offset="1" stop-color="#000" stop-opacity=".2"/>
</linearGradient>
<rect rx="3" width="{total}" height="20" fill="#555"/>
<rect rx="3" x="{label_width}" width="{status_width}" height="20" fill="{color}"/>
<rect rx="3" width="{total}" height="20" fill="url(#a)"/>
<g fill="#fff" text-anchor="middle" font-family="Verdana,DejaVu Sans,sans-serif" font-size="110">
<text aria-hidden="true" x="{label_center}" y="150" fill="#010101" fill-opacity=".3" transform="scale(.1)">{label}</text>
<text x="{label_center}" y="140" transform="scale(.1)">{label}</text>
<text aria-hidden="true" x="{status_center}" y="150" fill="#010101" fill-opacity=".3" transform="scale(.1)">{status}</text>
<text x="{status_center}" y="140" transform="scale(.1)">{status}</text>
</g>
</svg>"##
    )
}

#[cfg(test)]
mod tests {
    use super::{Badge, badge_svg};
    use crate::{Error, Index, fixtures};
    use state::research::{ArtifactId, ArtifactKind, Consensus, VerifierId};

    fn id(value: &str) -> ArtifactId {
        ArtifactId(value.into())
    }

    fn verifier(value: &str) -> VerifierId {
        VerifierId(value.into())
    }

    #[test]
    fn badge_lists_every_toolchain_and_respects_attribution_disclosure() {
        let index = Index::from_snapshot(&fixtures::sample_state());
        let badge = index.badge(&id("proof-pythagoras")).expect("badge");
        assert_eq!(badge.artifact_id, id("proof-pythagoras"));
        assert_eq!(badge.kind, ArtifactKind::ProofModule);
        assert_eq!(badge.consensus, Consensus::Verified);
        assert_eq!(
            badge.toolchain_matrix,
            vec![
                ("lean".to_string(), "4.35.0".to_string()),
                ("lean".to_string(), "4.36.0".to_string()),
            ]
        );
        assert_eq!(
            badge.verifiers,
            vec![verifier("verifier-lean-a"), verifier("verifier-lean-b")]
        );
        assert_eq!(badge.evidence.len(), 2);
        assert!(badge.evidence[0] < badge.evidence[1]);
        assert_eq!(badge.attribution, None);

        let disclosed = index.badge(&id("dataset-samples")).expect("badge");
        assert_eq!(disclosed.attribution, Some("dr-kim".to_string()));
        assert_eq!(
            disclosed.toolchain_matrix,
            vec![("sandboxed-python".to_string(), "3.11.9".to_string())]
        );

        let uncertain = index.badge(&id("experiment-replication")).expect("badge");
        assert_eq!(uncertain.consensus, Consensus::Uncertain);
        assert_eq!(
            uncertain.toolchain_matrix,
            vec![
                ("clang".to_string(), "17.0.6".to_string()),
                ("gcc".to_string(), "13.2.0".to_string()),
            ]
        );
        assert!(matches!(
            index.badge(&id("missing")),
            Err(Error::NotFound(_))
        ));
    }

    #[test]
    fn badge_svg_escapes_markup_and_is_byte_deterministic() {
        let badge = Badge {
            artifact_id: id("a<b>&\"'"),
            kind: ArtifactKind::ProofModule,
            consensus: Consensus::Verified,
            toolchain_matrix: vec![("lean".to_string(), "4.35.0".to_string())],
            verifiers: vec![verifier("verifier-lean-a")],
            evidence: vec!["digest".to_string()],
            attribution: None,
        };
        let svg = badge_svg(&badge);
        assert!(svg.starts_with("<svg xmlns=\"http://www.w3.org/2000/svg\""));
        assert!(svg.contains("a&lt;b&gt;&amp;&quot;&apos;"));
        assert!(!svg.contains("a<b>"));
        assert!(svg.contains("verified · 1 verifiers"));
        assert!(svg.contains("#4c1"));
        assert!(svg.contains("role=\"img\""));
        assert_eq!(svg, badge_svg(&badge));
    }
}
