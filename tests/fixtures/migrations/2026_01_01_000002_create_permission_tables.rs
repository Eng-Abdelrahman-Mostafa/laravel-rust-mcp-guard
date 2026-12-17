pub async fn migrate(tx: &mut laravel::db::Transaction<'_>) -> laravel::Result<()> {
    #[cfg(feature = "permission")]
    spatie_permission::migrate(tx).await?;
    #[cfg(not(feature = "permission"))]
    let _ = tx;
    Ok(())
}
