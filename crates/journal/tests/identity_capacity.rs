//! Local enrollment and paged catch-up with two independent durable logs.
use identity::trust::{GenesisBuilder, RecordBuilder};
use journal::{Error, Identity, Result, trust::TrustLog};
use protocol::{Namespace, TrustAction, TrustRecord};
use std::{
    fs,
    io::{BufRead, BufReader, Read},
    path::Path,
    time::Instant,
};

fn append(
    log: &mut TrustLog,
    founder: &Identity,
    member: Option<&Identity>,
    action: TrustAction,
) -> Result<()> {
    let mut draft = RecordBuilder::new(log.state(), action);
    draft.sign(founder)?;
    if let Some(member) = member {
        draft.sign(member)?;
    }
    log.append(draft.finish()?)
}

fn catch_up(source: &TrustLog, replica: &mut TrustLog) -> Result<()> {
    let start = Instant::now();
    let previous = replica.state().checkpoint().sequence;
    loop {
        let page = source.page(replica.state().checkpoint())?;
        if page.is_empty() {
            break;
        }
        for record in page {
            replica.append(record)?;
        }
    }
    assert_eq!(source.state().checkpoint(), replica.state().checkpoint());
    println!(
        "delta_records={} sync_ms={}",
        replica.state().checkpoint().sequence - previous,
        start.elapsed().as_millis()
    );
    Ok(())
}

/// Recover its single founder from the service registration, checking the
/// reconstructed genesis against the pin saved outside the log directory.
fn pinned_genesis(dir: &Path, pin: &str) -> Result<protocol::TrustGenesis> {
    let path = dir.join("source.jsonl");
    let mut first = Vec::new();
    BufReader::new(fs::File::open(&path)?)
        .take((protocol::MAX_TRUST_RECORD + 1) as u64)
        .read_until(b'\n', &mut first)?;
    let record: TrustRecord = serde_json::from_slice(&first).map_err(Error::protocol)?;
    let [signer] = record.signatures.as_slice() else {
        return Err(Error::Denied);
    };
    let key = identity::PublicKey::from_bytes(&signer.public_key)?;
    let namespace = Namespace::new("capacity", 1)?;
    let (genesis, computed) = GenesisBuilder::new(namespace.clone(), 1)
        .founder(key.to_peer_id(), "lab", key)
        .build()?;
    if computed != pin {
        return Err(Error::Denied);
    }
    Ok(genesis)
}

/// Resume only replication. The fixture doesn't retain the signing secret.
fn recover(dir: &Path, pin: &str) -> Result<()> {
    let path = dir.join("source.jsonl");
    let genesis = pinned_genesis(dir, pin)?;
    let namespace = genesis.namespace.clone();
    let open = |path: &Path| TrustLog::open_with_namespace(path, &genesis, pin, namespace.clone());
    let started = Instant::now();
    let (source, mut replica) = std::thread::scope(|threads| {
        let source = threads.spawn(|| open(&path));
        let replica = open(&dir.join("replica.jsonl"))?;
        Ok::<_, Error>((source.join().map_err(|_| Error::Stopped)??, replica))
    })?;
    println!(
        "source_sequence={} replica_sequence={} replay_ms={}",
        source.state().checkpoint().sequence,
        replica.state().checkpoint().sequence,
        started.elapsed().as_millis()
    );
    catch_up(&source, &mut replica)?;
    assert_eq!(replica.log_bytes(), source.log_bytes());
    println!(
        "recovered_head={} bytes={} segments={}",
        source.state().checkpoint().head,
        source.log_bytes(),
        source.segment_count()
    );
    Ok(())
}

#[test]
#[ignore = "writes and syncs two identity logs up to the first capacity limit"]
fn identity_capacity() -> Result<()> {
    if let Some(dir) = std::env::var_os("MISTLETOE_ENROLLMENT_RECOVER") {
        let pin = std::env::var("MISTLETOE_ENROLLMENT_PIN").map_err(Error::protocol)?;
        return recover(Path::new(&dir), &pin);
    }
    let temp;
    let dir = if let Some(dir) = std::env::var_os("MISTLETOE_ENROLLMENT_DIR") {
        fs::create_dir(&dir)?;
        std::path::PathBuf::from(dir)
    } else {
        temp = tempfile::tempdir()?;
        temp.path().to_owned()
    };
    let path = dir.join("source.jsonl");
    let founder = Identity::generate();
    let namespace = Namespace::new("capacity", 1)?;
    let (genesis, pin) = GenesisBuilder::new(namespace.clone(), 1)
        .founder(founder.peer_id(), "lab", founder.public_key())
        .build()?;
    println!("genesis_pin={pin}");
    let open = |path: &Path| TrustLog::open_with_namespace(path, &genesis, &pin, namespace.clone());
    let mut log = open(&path)?;
    let mut replica = open(&dir.join("replica.jsonl"))?;
    append(
        &mut log,
        &founder,
        None,
        TrustAction::RegisterService {
            service: "agentic".into(),
            audience: founder.peer_id().to_string(),
            club: "lab".into(),
        },
    )?;
    let limit: usize = std::env::var("MISTLETOE_ENROLLMENT_LIMIT")
        .unwrap_or_else(|_| "100000".into())
        .parse()
        .map_err(Error::protocol)?;
    assert!((1..=100_000).contains(&limit));
    let mut enrolled: usize = 0;
    for target in [1_000, 10_000, 100_000] {
        let target = target.min(limit);
        let start = Instant::now();
        let previous = enrolled;
        while enrolled < target {
            let key = Identity::generate();
            let member = key.peer_id().to_string();
            let actions = [
                (
                    "confirm",
                    Some(&key),
                    TrustAction::ConfirmMember {
                        member: member.clone(),
                        club: "lab".into(),
                        device: Some(member.clone()),
                        evidence: "manual".into(),
                        verifier: None,
                    },
                ),
                (
                    "grant",
                    None,
                    TrustAction::GrantPermission {
                        id: format!("grant-{enrolled}"),
                        member,
                        service: "agentic".into(),
                        permission: "write".into(),
                    },
                ),
            ];
            for (phase, cosigner, action) in actions {
                let checkpoint = log.state().checkpoint().clone();
                match append(&mut log, &founder, cosigner, action) {
                    Ok(()) => {}
                    Err(Error::Capacity) => {
                        assert_eq!(&checkpoint, log.state().checkpoint());
                        println!(
                            "capacity phase={phase} enrolled={enrolled} bytes={} segments={}",
                            log.log_bytes(),
                            log.segment_count()
                        );
                        catch_up(&log, &mut replica)?;
                        drop(log);
                        assert_eq!(open(&path)?.state().checkpoint(), &checkpoint);
                        return Ok(());
                    }
                    Err(error) => {
                        eprintln!(
                            "error phase={phase} enrolled={enrolled} bytes={} segments={} error={error}",
                            log.log_bytes(),
                            log.segment_count()
                        );
                        return Err(error);
                    }
                }
            }
            enrolled += 1;
            if enrolled.is_multiple_of(10_000) && enrolled < target {
                println!(
                    "progress enrolled={enrolled} bytes={} segments={}",
                    log.log_bytes(),
                    log.segment_count()
                );
            }
        }
        println!(
            "enrolled={enrolled} batch={} enroll_ms={} bytes={} segments={}",
            enrolled - previous,
            start.elapsed().as_millis(),
            log.log_bytes(),
            log.segment_count()
        );
        catch_up(&log, &mut replica)?;
        if target == limit {
            break;
        }
    }
    let checkpoint = log.state().checkpoint().clone();
    assert_eq!(checkpoint.sequence, 1 + 2 * enrolled as u64);
    if enrolled == 100_000 {
        let key = Identity::generate();
        let mut extra = RecordBuilder::confirm_member(
            log.state(),
            key.peer_id().to_string(),
            "lab",
            Some(key.peer_id()),
            "manual",
        );
        extra.sign(&founder)?.sign(&key)?;
        let size = log.log_bytes();
        assert!(matches!(log.append(extra.build()), Err(Error::Capacity)));
        assert_eq!(size, log.log_bytes());
        assert_eq!(log.state().checkpoint(), &checkpoint);
        println!(
            "capacity phase=confirm enrolled={enrolled} bytes={size} segments={}",
            log.segment_count()
        );
    }
    drop(log);
    let start = Instant::now();
    assert_eq!(open(&path)?.state().checkpoint(), &checkpoint);
    println!("reopen_ms={}", start.elapsed().as_millis());
    Ok(())
}

#[test]
fn catch_up_after_interruption_requires_the_saved_genesis_pin() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let founder = Identity::generate();
    let namespace = Namespace::new("capacity", 1)?;
    let (genesis, pin) = GenesisBuilder::new(namespace.clone(), 1)
        .founder(founder.peer_id(), "lab", founder.public_key())
        .build()?;
    let open = |name: &str| {
        TrustLog::open_with_namespace(&dir.path().join(name), &genesis, &pin, namespace.clone())
    };
    let mut source = open("source.jsonl")?;
    let mut replica = open("replica.jsonl")?;
    append(
        &mut source,
        &founder,
        None,
        TrustAction::RegisterService {
            service: "agentic".into(),
            audience: founder.peer_id().to_string(),
            club: "lab".into(),
        },
    )?;
    catch_up(&source, &mut replica)?;
    let partial = replica.state().checkpoint().clone();
    append(
        &mut source,
        &founder,
        None,
        TrustAction::GrantPermission {
            id: "partial".into(),
            member: founder.peer_id().to_string(),
            service: "agentic".into(),
            permission: "write".into(),
        },
    )?;
    let expected = source.state().checkpoint().clone();
    drop((source, replica));
    assert!(matches!(
        recover(dir.path(), &"0".repeat(64)),
        Err(Error::Denied)
    ));
    assert_eq!(open("replica.jsonl")?.state().checkpoint(), &partial);
    recover(dir.path(), &pin)?;
    assert_eq!(open("replica.jsonl")?.state().checkpoint(), &expected);
    Ok(())
}

/// Read only the first segment. Measure the history component of Machine::prepare
/// without creating another log, updating checkpoints or starting any voters.
#[test]
#[ignore = "requires a retained enrollment fixture with at least 300 members"]
fn consensus_history_cost() -> Result<()> {
    use identity::trust::TrustState;
    use journal::journal::TrustHistory;
    use std::hint::black_box;

    let dir = std::env::var("MISTLETOE_PROFILE_DIR").map_err(Error::protocol)?;
    let dir = Path::new(&dir);
    let pin = std::env::var("MISTLETOE_ENROLLMENT_PIN").map_err(Error::protocol)?;
    let genesis = pinned_genesis(dir, &pin)?;
    let mut history = TrustHistory {
        genesis,
        records: vec![],
    };
    let mut reader = BufReader::new(fs::File::open(dir.join("source.jsonl"))?);
    for count in [1, 10, 100, 146, 147, 274, 275, 300] {
        while history.records.len() < 2 * count + 1 {
            let mut line = Vec::new();
            (&mut reader)
                .take((protocol::MAX_TRUST_RECORD + 1) as u64)
                .read_until(b'\n', &mut line)?;
            if line.last() != Some(&b'\n') {
                return Err(Error::Denied);
            }
            history
                .records
                .push(serde_json::from_slice(&line).map_err(Error::protocol)?);
        }
        let bytes = serde_json::to_vec(&history).map_err(Error::protocol)?.len();
        let mut times = Vec::new();
        let mut cached = Vec::new();
        let mut checkpoint_bytes = 0;
        for _ in 0..5 {
            let start = Instant::now();
            let copy = black_box(history.clone());
            let mut trust = TrustState::new(&copy.genesis, &pin)?;
            for record in &copy.records {
                trust.apply(record)?;
            }
            assert_eq!(trust.members().len(), count + 1);
            assert_eq!(
                black_box(serde_json::to_vec(&copy).map_err(Error::protocol)?).len(),
                bytes
            );
            times.push(start.elapsed().as_micros());
            // Compare the same history-only operations at an unchanged head.
            // The signed command, its verification and state transition are
            // intentionally excluded from both paths.
            let verified = std::sync::Arc::new(trust);
            let target = verified.checkpoint().clone();
            let start = Instant::now();
            for _ in 0..100 {
                assert_eq!(
                    TrustState::genesis_digest(black_box(&history.genesis))?,
                    pin
                );
                let trust = black_box(verified.clone());
                assert_eq!(trust.checkpoint(), &target);
                checkpoint_bytes =
                    black_box(serde_json::to_vec(&target).map_err(Error::protocol)?).len();
            }
            cached.push(start.elapsed().as_nanos() / 100);
        }
        times.sort_unstable();
        cached.sort_unstable();
        println!(
            "checkpoint_bytes={checkpoint_bytes} unchanged_median_ns={}",
            cached[2]
        );
        println!(
            "members={count} history_bytes={bytes} prepare_history_median_us={}",
            times[2]
        );
    }
    Ok(())
}
