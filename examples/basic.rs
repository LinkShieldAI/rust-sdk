use linkshieldai::LinkShieldAI;

#[tokio::main]
async fn main() -> linkshieldai::Result<()> {
    let client = LinkShieldAI::new("")?;
    let result = client.basic_check("https://example.com").await?;

    println!("{:?}", result.result);
    println!("{}", result.is_malicious);

    Ok(())
}
