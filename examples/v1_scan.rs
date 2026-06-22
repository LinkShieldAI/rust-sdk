use linkshieldai::LinkShieldAI;

#[tokio::main]
async fn main() -> linkshieldai::Result<()> {
    let client = LinkShieldAI::new(std::env::var("LINKSHIELDAI_API_KEY").unwrap_or_default())?;
    let result = client.scan("https://example.com", "standard").await?;
    println!("{} {}", result.verdict, result.request_id);
    Ok(())
}
