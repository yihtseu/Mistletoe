//! Start one read-only sum verifier from a private plan.
use agentic::{Error, Result, config, reference::Plan};
use std::path::Path;

#[tokio::main]
async fn main() -> Result<()> {
    let path = std::env::args_os()
        .nth(1)
        .ok_or_else(|| Error::protocol("expected plan path"))?;
    let plan: Plan = config::read_json(Path::new(&path))?;
    let address = plan.listen;
    let router = plan.router()?;
    let listener = tokio::net::TcpListener::bind(address).await?;
    eprintln!("http://{}/mcp", listener.local_addr()?);
    axum::serve(listener, router).await?;
    Ok(())
}
