use mitsuzo_migration::Migrator;
use sea_orm::{ConnectionTrait, Database, DbBackend, Statement};
use sea_orm_migration::MigratorTrait;

#[tokio::test]
async fn migrations_are_idempotent_and_reversible() {
    let db = Database::connect("sqlite::memory:").await.unwrap();

    Migrator::up(&db, None).await.unwrap();
    let applied_once = Migrator::get_applied_migrations(&db).await.unwrap();
    assert_eq!(applied_once.len(), 7);

    // Startup may call the migrator more than once; this must be harmless.
    Migrator::up(&db, None).await.unwrap();
    let applied_twice = Migrator::get_applied_migrations(&db).await.unwrap();
    let once_names: Vec<_> = applied_once.iter().map(|m| m.name()).collect();
    let twice_names: Vec<_> = applied_twice.iter().map(|m| m.name()).collect();
    assert_eq!(twice_names, once_names);

    Migrator::down(&db, None).await.unwrap();
    assert!(
        Migrator::get_applied_migrations(&db)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn existing_pastes_are_classified_by_recipient_mode() {
    let db = Database::connect("sqlite::memory:").await.unwrap();
    Migrator::up(&db, Some(2)).await.unwrap();
    for (id, recipient) in [("password", "NULL"), ("recipient", "X'01'")] {
        db.execute_unprepared(&format!(
            "INSERT INTO pastes (id, try_count, expiration_timestamp, data_type, total_chunks, received_chunks, allow_download, burn_after_read, recipient_kid, burn_receipt_hash, burned) VALUES ('{id}', 0, 0, X'00', 1, 0, 1, 0, {recipient}, X'00', 0)"
        )).await.unwrap();
    }
    Migrator::up(&db, None).await.unwrap();
    for (id, expected) in [
        ("password", "argon2id-hkdf-sha256-chacha20poly1305"),
        ("recipient", "x25519-hkdf-sha256-chacha20poly1305"),
    ] {
        let row = db
            .query_one_raw(Statement::from_sql_and_values(
                DbBackend::Sqlite,
                "SELECT version FROM pastes WHERE id = ?",
                [id.into()],
            ))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.try_get::<String>("", "version").unwrap(), expected);
    }
}

#[tokio::test]
async fn failed_uuid_backfill_rolls_back_schema_and_retries() {
    use sea_orm_migration::SchemaManager;

    let db = Database::connect("sqlite::memory:").await.unwrap();
    Migrator::up(&db, Some(5)).await.unwrap();
    db.execute_unprepared(
        "INSERT INTO pastes (id, try_count, expiration_timestamp, data_type, total_chunks,         received_chunks, allow_download, burn_after_read, burn_receipt_hash, burned)         VALUES ('123456', 3, 0, X'00', 1, 0, 1, 0, X'00', 0)",
    )
    .await
    .unwrap();
    db.execute_unprepared(
        "CREATE TRIGGER stop_backfill BEFORE UPDATE ON pastes          BEGIN SELECT RAISE(ABORT, 'fixture fault'); END",
    )
    .await
    .unwrap();

    assert!(Migrator::up(&db, None).await.is_err());
    let schema = SchemaManager::new(&db);
    assert!(!schema.has_column("pastes", "uid").await.unwrap());
    assert!(
        schema
            .has_column("paste_credentials", "paste_id")
            .await
            .unwrap()
    );
    assert_eq!(
        Migrator::get_applied_migrations(&db).await.unwrap().len(),
        5
    );
    db.execute_unprepared("DROP TRIGGER stop_backfill")
        .await
        .unwrap();

    Migrator::up(&db, None).await.unwrap();
    assert!(schema.has_column("pastes", "uid").await.unwrap());
    assert!(
        schema
            .has_column("paste_credentials", "paste_uid")
            .await
            .unwrap()
    );
    assert_eq!(
        Migrator::get_applied_migrations(&db).await.unwrap().len(),
        7
    );

    assert!(Migrator::down(&db, Some(1)).await.is_err());
    assert!(schema.has_column("pastes", "content_nonce").await.unwrap());
    assert_eq!(
        Migrator::get_applied_migrations(&db).await.unwrap().len(),
        7
    );
}

#[tokio::test]
async fn resumes_the_previous_nontransactional_migration_without_changing_existing_ids() {
    let db = Database::connect("sqlite::memory:").await.unwrap();
    Migrator::up(&db, Some(5)).await.unwrap();
    db.execute_unprepared("ALTER TABLE pastes ADD COLUMN uid TEXT")
        .await
        .unwrap();
    db.execute_unprepared("ALTER TABLE paste_credentials RENAME COLUMN paste_id TO paste_uid")
        .await
        .unwrap();
    let uid = "0198ff6a-8119-7000-8000-0123456789ab";
    db.execute_raw(Statement::from_sql_and_values(
        DbBackend::Sqlite,
        "INSERT INTO pastes (id, uid, try_count, expiration_timestamp, data_type, total_chunks,          received_chunks, allow_download, burn_after_read, burn_receipt_hash, burned)          VALUES ('123456', ?, 3, 0, X'00', 1, 0, 1, 0, X'00', 0)",
        [uid.into()],
    )).await.unwrap();
    db.execute_unprepared(
        "INSERT INTO paste_credentials (paste_uid, salt) VALUES ('123456', X'01')",
    )
    .await
    .unwrap();

    Migrator::up(&db, None).await.unwrap();
    let row = db
        .query_one_raw(Statement::from_string(
            DbBackend::Sqlite,
            "SELECT id, uid, salt FROM pastes JOIN paste_credentials ON uid = paste_uid",
        ))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.try_get::<String>("", "id").unwrap(), "123456");
    assert_eq!(row.try_get::<String>("", "uid").unwrap(), uid);
    assert_eq!(row.try_get::<Vec<u8>>("", "salt").unwrap(), [1]);
}
