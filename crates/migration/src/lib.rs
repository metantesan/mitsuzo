use sea_orm_migration::prelude::*;

pub struct Migrator;

#[async_trait::async_trait]
impl MigratorTrait for Migrator {
    fn migrations() -> Vec<Box<dyn MigrationTrait>> {
        vec![
            Box::new(m20260927_000001_initial::Migration),
            Box::new(m20261013_000002_upload_token::Migration),
            Box::new(m20261031_000003_paste_version::Migration),
            Box::new(m20261031_000004_account_xwing_key::Migration),
            Box::new(m20261031_000005_recipient_xwing::Migration),
            Box::new(m20261227_000006_paste_uid_lifecycle::Migration),
            Box::new(m20261227_000007_storage_and_account_recovery::Migration),
            Box::new(m20261228_000008_encrypted_bundle_metadata::Migration),
            Box::new(m20261229_000009_multi_recipient::Migration),
        ]
    }
}

mod m20261031_000005_recipient_xwing {
    use super::PasteRecipients;
    use sea_orm_migration::prelude::*;
    pub struct Migration;
    impl MigrationName for Migration {
        fn name(&self) -> &str {
            "m20261031_000005_recipient_xwing"
        }
    }
    #[async_trait::async_trait]
    impl MigrationTrait for Migration {
        fn use_transaction(&self) -> Option<bool> {
            Some(true)
        }

        async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
            manager
                .alter_table(
                    Table::alter()
                        .table(PasteRecipients::Table)
                        .add_column(ColumnDef::new(PasteRecipients::XwingCiphertext).binary())
                        .to_owned(),
                )
                .await
        }
        async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
            manager
                .alter_table(
                    Table::alter()
                        .table(PasteRecipients::Table)
                        .drop_column(PasteRecipients::XwingCiphertext)
                        .to_owned(),
                )
                .await
        }
    }
}

mod m20261031_000004_account_xwing_key {
    use super::Accounts;
    use sea_orm_migration::prelude::*;
    pub struct Migration;
    impl MigrationName for Migration {
        fn name(&self) -> &str {
            "m20261031_000004_account_xwing_key"
        }
    }
    #[async_trait::async_trait]
    impl MigrationTrait for Migration {
        fn use_transaction(&self) -> Option<bool> {
            Some(true)
        }

        async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
            manager
                .alter_table(
                    Table::alter()
                        .table(Accounts::Table)
                        .add_column(ColumnDef::new(Accounts::XwingPubkey).binary())
                        .to_owned(),
                )
                .await
        }
        async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
            manager
                .alter_table(
                    Table::alter()
                        .table(Accounts::Table)
                        .drop_column(Accounts::XwingPubkey)
                        .to_owned(),
                )
                .await
        }
    }
}

mod m20261031_000003_paste_version {
    use super::Pastes;
    use sea_orm::sea_query::{Expr, Query};
    use sea_orm_migration::prelude::*;

    pub struct Migration;

    impl MigrationName for Migration {
        fn name(&self) -> &str {
            "m20261031_000003_paste_version"
        }
    }

    #[async_trait::async_trait]
    impl MigrationTrait for Migration {
        fn use_transaction(&self) -> Option<bool> {
            Some(true)
        }

        async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
            manager
                .alter_table(
                    Table::alter()
                        .table(Pastes::Table)
                        .add_column(
                            ColumnDef::new(Pastes::Version)
                                .string()
                                .not_null()
                                .default("argon2id-hkdf-sha256-chacha20poly1305"),
                        )
                        .to_owned(),
                )
                .await?;
            manager
                .exec_stmt(
                    Query::update()
                        .table(Pastes::Table)
                        .value(Pastes::Version, "x25519-hkdf-sha256-chacha20poly1305")
                        .and_where(Expr::col(Pastes::RecipientKid).is_not_null())
                        .to_owned(),
                )
                .await?;
            Ok(())
        }

        async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
            manager
                .alter_table(
                    Table::alter()
                        .table(Pastes::Table)
                        .drop_column(Pastes::Version)
                        .to_owned(),
                )
                .await
        }
    }
}

mod m20260927_000001_initial {
    use super::{
        Accounts, AppState, PasteChunks, PasteCredentials, PasteRecipients, Pastes, RecipientInbox,
        Stats,
    };
    use sea_orm_migration::prelude::*;

    pub struct Migration;

    #[async_trait::async_trait]
    impl MigrationName for Migration {
        fn name(&self) -> &str {
            "m20260927_000001_initial"
        }
    }

    #[async_trait::async_trait]
    impl MigrationTrait for Migration {
        fn use_transaction(&self) -> Option<bool> {
            Some(true)
        }

        async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
            manager
                .create_table(
                    Table::create()
                        .table(Pastes::Table)
                        .if_not_exists()
                        .col(ColumnDef::new(Pastes::Id).string().not_null().primary_key())
                        .col(ColumnDef::new(Pastes::TryCount).unsigned().not_null())
                        .col(
                            ColumnDef::new(Pastes::ExpirationTimestamp)
                                .unsigned()
                                .not_null(),
                        )
                        .col(ColumnDef::new(Pastes::DataType).binary().not_null())
                        .col(ColumnDef::new(Pastes::Filename).string())
                        .col(ColumnDef::new(Pastes::ContentType).string())
                        .col(ColumnDef::new(Pastes::TotalChunks).unsigned().not_null())
                        .col(ColumnDef::new(Pastes::ReceivedChunks).unsigned().not_null())
                        .col(ColumnDef::new(Pastes::AllowDownload).boolean().not_null())
                        .col(ColumnDef::new(Pastes::BurnAfterRead).boolean().not_null())
                        .col(ColumnDef::new(Pastes::RecipientPub).binary())
                        .col(ColumnDef::new(Pastes::RecipientKid).binary())
                        .col(ColumnDef::new(Pastes::BurnReceiptHash).binary().not_null())
                        .col(ColumnDef::new(Pastes::Burned).boolean().not_null())
                        .to_owned(),
                )
                .await?;
            manager
                .create_table(
                    Table::create()
                        .table(PasteCredentials::Table)
                        .if_not_exists()
                        .col(
                            ColumnDef::new(PasteCredentials::PasteId)
                                .string()
                                .not_null()
                                .primary_key(),
                        )
                        .col(ColumnDef::new(PasteCredentials::Salt).binary())
                        .col(ColumnDef::new(PasteCredentials::PasswordHash).binary())
                        .col(ColumnDef::new(PasteCredentials::WrapNonce).binary())
                        .col(ColumnDef::new(PasteCredentials::WrappedKey).binary())
                        .to_owned(),
                )
                .await?;
            manager
                .create_table(
                    Table::create()
                        .table(PasteRecipients::Table)
                        .if_not_exists()
                        .col(
                            ColumnDef::new(PasteRecipients::PasteId)
                                .string()
                                .not_null()
                                .primary_key(),
                        )
                        .col(
                            ColumnDef::new(PasteRecipients::RecipientKid)
                                .binary()
                                .not_null(),
                        )
                        .col(
                            ColumnDef::new(PasteRecipients::EphemeralPub)
                                .binary()
                                .not_null(),
                        )
                        .col(ColumnDef::new(PasteRecipients::Nonce).binary().not_null())
                        .col(
                            ColumnDef::new(PasteRecipients::SealedCek)
                                .binary()
                                .not_null(),
                        )
                        .to_owned(),
                )
                .await?;
            manager
                .create_table(
                    Table::create()
                        .table(PasteChunks::Table)
                        .if_not_exists()
                        .col(ColumnDef::new(PasteChunks::PasteId).string().not_null())
                        .col(
                            ColumnDef::new(PasteChunks::ChunkIndex)
                                .unsigned()
                                .not_null(),
                        )
                        .primary_key(
                            Index::create()
                                .col(PasteChunks::PasteId)
                                .col(PasteChunks::ChunkIndex),
                        )
                        .to_owned(),
                )
                .await?;
            manager
                .create_table(
                    Table::create()
                        .table(RecipientInbox::Table)
                        .if_not_exists()
                        .col(
                            ColumnDef::new(RecipientInbox::RecipientKid)
                                .binary()
                                .not_null(),
                        )
                        .col(ColumnDef::new(RecipientInbox::PasteId).string().not_null())
                        .col(ColumnDef::new(RecipientInbox::Listing).binary().not_null())
                        .primary_key(
                            Index::create()
                                .col(RecipientInbox::RecipientKid)
                                .col(RecipientInbox::PasteId),
                        )
                        .to_owned(),
                )
                .await?;
            manager
                .create_table(
                    Table::create()
                        .table(Accounts::Table)
                        .if_not_exists()
                        .col(
                            ColumnDef::new(Accounts::Kid)
                                .binary()
                                .not_null()
                                .primary_key(),
                        )
                        .col(ColumnDef::new(Accounts::Pubkey).binary().not_null())
                        .col(ColumnDef::new(Accounts::Name).string().not_null())
                        .col(ColumnDef::new(Accounts::CreatedAt).unsigned().not_null())
                        .to_owned(),
                )
                .await?;
            manager
                .create_table(
                    Table::create()
                        .table(Stats::Table)
                        .if_not_exists()
                        .col(ColumnDef::new(Stats::Key).string().not_null().primary_key())
                        .col(ColumnDef::new(Stats::Value).unsigned().not_null())
                        .to_owned(),
                )
                .await?;
            manager
                .create_table(
                    Table::create()
                        .table(AppState::Table)
                        .if_not_exists()
                        .col(
                            ColumnDef::new(AppState::Key)
                                .string()
                                .not_null()
                                .primary_key(),
                        )
                        .col(ColumnDef::new(AppState::Value).binary().not_null())
                        .to_owned(),
                )
                .await
        }

        async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
            manager
                .drop_table(Table::drop().table(AppState::Table).to_owned())
                .await?;
            manager
                .drop_table(Table::drop().table(Stats::Table).to_owned())
                .await?;
            manager
                .drop_table(Table::drop().table(Accounts::Table).to_owned())
                .await?;
            manager
                .drop_table(Table::drop().table(RecipientInbox::Table).to_owned())
                .await?;
            manager
                .drop_table(Table::drop().table(PasteChunks::Table).to_owned())
                .await?;
            manager
                .drop_table(Table::drop().table(PasteRecipients::Table).to_owned())
                .await?;
            manager
                .drop_table(Table::drop().table(PasteCredentials::Table).to_owned())
                .await?;
            manager
                .drop_table(Table::drop().table(Pastes::Table).to_owned())
                .await?;
            Ok(())
        }
    }
}

mod m20261013_000002_upload_token {
    use super::Pastes;
    use sea_orm_migration::prelude::*;

    pub struct Migration;

    #[async_trait::async_trait]
    impl MigrationName for Migration {
        fn name(&self) -> &str {
            "m20261013_000002_upload_token"
        }
    }

    #[async_trait::async_trait]
    impl MigrationTrait for Migration {
        fn use_transaction(&self) -> Option<bool> {
            Some(true)
        }

        async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
            manager
                .alter_table(
                    Table::alter()
                        .table(Pastes::Table)
                        .add_column(ColumnDef::new(Pastes::UploadTokenHash).binary().null())
                        .to_owned(),
                )
                .await
        }

        async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
            manager
                .alter_table(
                    Table::alter()
                        .table(Pastes::Table)
                        .drop_column(Pastes::UploadTokenHash)
                        .to_owned(),
                )
                .await
        }
    }
}

mod m20261227_000006_paste_uid_lifecycle {
    use super::*;
    use sea_orm::sea_query::{Expr, Index, Query};
    use uuid::Uuid;

    pub struct Migration;

    impl MigrationName for Migration {
        fn name(&self) -> &str {
            "m20261227_000006_paste_uid_lifecycle"
        }
    }

    #[async_trait::async_trait]
    impl MigrationTrait for Migration {
        fn use_transaction(&self) -> Option<bool> {
            Some(true)
        }

        async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
            // The first implementation of this migration could stop after any
            // statement. Resume that schema without replacing assigned UUIDs.
            if !manager.has_column("pastes", "uid").await? {
                manager
                    .alter_table(
                        Table::alter()
                            .table(Pastes::Table)
                            .add_column(ColumnDef::new(Pastes::Uid).string().null())
                            .to_owned(),
                    )
                    .await?;
            }
            if !manager.has_column("pastes", "state").await? {
                manager
                    .alter_table(
                        Table::alter()
                            .table(Pastes::Table)
                            .add_column(
                                ColumnDef::new(Pastes::State)
                                    .string()
                                    .not_null()
                                    .default("uploading"),
                            )
                            .to_owned(),
                    )
                    .await?;
            }

            let old_rows = manager
                .get_connection()
                .query_all(
                    &Query::select()
                        .columns([Pastes::Id, Pastes::Uid])
                        .from(Pastes::Table)
                        .to_owned(),
                )
                .await?;
            let mut mappings = Vec::with_capacity(old_rows.len());
            for row in old_rows {
                let id: String = row.try_get("", "id")?;
                let uid = match row.try_get::<Option<String>>("", "uid")? {
                    Some(uid) => uid,
                    None => {
                        let uid = Uuid::now_v7().to_string();
                        manager
                            .exec_stmt(
                                Query::update()
                                    .table(Pastes::Table)
                                    .value(Pastes::Uid, uid.clone())
                                    .and_where(Expr::col(Pastes::Id).eq(id.clone()))
                                    .to_owned(),
                            )
                            .await?;
                        uid
                    }
                };
                mappings.push((id, uid));
            }
            manager
                .create_index(
                    Index::create()
                        .if_not_exists()
                        .name("idx_pastes_uid")
                        .table(Pastes::Table)
                        .col(Pastes::Uid)
                        .unique()
                        .to_owned(),
                )
                .await?;

            if manager.has_column("paste_credentials", "paste_id").await? {
                manager
                    .alter_table(
                        Table::alter()
                            .table(PasteCredentials::Table)
                            .rename_column(PasteCredentials::PasteId, PasteCredentials::PasteUid)
                            .to_owned(),
                    )
                    .await?;
            }
            if manager.has_column("paste_recipients", "paste_id").await? {
                manager
                    .alter_table(
                        Table::alter()
                            .table(PasteRecipients::Table)
                            .rename_column(PasteRecipients::PasteId, PasteRecipients::PasteUid)
                            .to_owned(),
                    )
                    .await?;
            }
            if manager.has_column("paste_chunks", "paste_id").await? {
                manager
                    .alter_table(
                        Table::alter()
                            .table(PasteChunks::Table)
                            .rename_column(PasteChunks::PasteId, PasteChunks::PasteUid)
                            .to_owned(),
                    )
                    .await?;
            }
            if !manager.has_column("paste_chunks", "chunk_len").await? {
                manager
                    .alter_table(
                        Table::alter()
                            .table(PasteChunks::Table)
                            .add_column(ColumnDef::new(PasteChunks::ChunkLen).integer().null())
                            .to_owned(),
                    )
                    .await?;
            }
            if manager.has_column("recipient_inbox", "paste_id").await? {
                manager
                    .alter_table(
                        Table::alter()
                            .table(RecipientInbox::Table)
                            .rename_column(RecipientInbox::PasteId, RecipientInbox::PasteUid)
                            .to_owned(),
                    )
                    .await?;
            }

            for (old_id, uid) in &mappings {
                for stmt in [
                    Query::update()
                        .table(PasteCredentials::Table)
                        .value(PasteCredentials::PasteUid, uid.clone())
                        .and_where(Expr::col(PasteCredentials::PasteUid).eq(old_id.clone()))
                        .to_owned(),
                    Query::update()
                        .table(PasteRecipients::Table)
                        .value(PasteRecipients::PasteUid, uid.clone())
                        .and_where(Expr::col(PasteRecipients::PasteUid).eq(old_id.clone()))
                        .to_owned(),
                    Query::update()
                        .table(PasteChunks::Table)
                        .value(PasteChunks::PasteUid, uid.clone())
                        .and_where(Expr::col(PasteChunks::PasteUid).eq(old_id.clone()))
                        .to_owned(),
                    Query::update()
                        .table(RecipientInbox::Table)
                        .value(RecipientInbox::PasteUid, uid.clone())
                        .and_where(Expr::col(RecipientInbox::PasteUid).eq(old_id.clone()))
                        .to_owned(),
                ] {
                    manager.exec_stmt(stmt).await?;
                }
            }

            if !manager.has_column("accounts", "verified").await? {
                manager
                    .alter_table(
                        Table::alter()
                            .table(Accounts::Table)
                            .add_column(
                                ColumnDef::new(Accounts::Verified)
                                    .boolean()
                                    .not_null()
                                    .default(true),
                            )
                            .to_owned(),
                    )
                    .await?;
            }
            Ok(())
        }

        async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
            require_empty_storage(manager).await?;
            manager
                .alter_table(
                    Table::alter()
                        .table(PasteCredentials::Table)
                        .rename_column(PasteCredentials::PasteUid, PasteCredentials::PasteId)
                        .to_owned(),
                )
                .await?;
            manager
                .alter_table(
                    Table::alter()
                        .table(PasteRecipients::Table)
                        .rename_column(PasteRecipients::PasteUid, PasteRecipients::PasteId)
                        .to_owned(),
                )
                .await?;
            manager
                .alter_table(
                    Table::alter()
                        .table(PasteChunks::Table)
                        .rename_column(PasteChunks::PasteUid, PasteChunks::PasteId)
                        .to_owned(),
                )
                .await?;
            manager
                .alter_table(
                    Table::alter()
                        .table(PasteChunks::Table)
                        .drop_column(PasteChunks::ChunkLen)
                        .to_owned(),
                )
                .await?;
            manager
                .alter_table(
                    Table::alter()
                        .table(RecipientInbox::Table)
                        .rename_column(RecipientInbox::PasteUid, RecipientInbox::PasteId)
                        .to_owned(),
                )
                .await?;

            manager
                .drop_index(Index::drop().name("idx_pastes_uid").to_owned())
                .await?;
            manager
                .alter_table(
                    Table::alter()
                        .table(Pastes::Table)
                        .drop_column(Pastes::Uid)
                        .to_owned(),
                )
                .await?;
            manager
                .alter_table(
                    Table::alter()
                        .table(Pastes::Table)
                        .drop_column(Pastes::State)
                        .to_owned(),
                )
                .await?;
            manager
                .exec_stmt(
                    Query::delete()
                        .from_table(AppState::Table)
                        .and_where(Expr::col(AppState::Key).eq("paste_uid_files_migrated"))
                        .to_owned(),
                )
                .await?;
            manager
                .alter_table(
                    Table::alter()
                        .table(Accounts::Table)
                        .drop_column(Accounts::Verified)
                        .to_owned(),
                )
                .await?;
            Ok(())
        }
    }
}

async fn require_empty_storage(manager: &SchemaManager<'_>) -> Result<(), DbErr> {
    use sea_orm::sea_query::Query;

    let db = manager.get_connection();
    let pastes = Query::select()
        .column(Pastes::Id)
        .from(Pastes::Table)
        .limit(1)
        .to_owned();
    let accounts = Query::select()
        .column(Accounts::Kid)
        .from(Accounts::Table)
        .limit(1)
        .to_owned();
    if db.query_one(&pastes).await?.is_some() || db.query_one(&accounts).await?.is_some() {
        return Err(DbErr::Custom(
            "Downgrade requires an empty database. Restore a matching pre-upgrade database and files backup.".into(),
        ));
    }
    Ok(())
}

mod m20261227_000007_storage_and_account_recovery {
    use super::*;

    pub struct Migration;

    impl MigrationName for Migration {
        fn name(&self) -> &str {
            "m20261227_000007_storage_and_account_recovery"
        }
    }

    #[async_trait::async_trait]
    impl MigrationTrait for Migration {
        fn use_transaction(&self) -> Option<bool> {
            Some(true)
        }

        async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
            manager
                .alter_table(
                    Table::alter()
                        .table(Pastes::Table)
                        .add_column(
                            ColumnDef::new(Pastes::StorageReconciled)
                                .boolean()
                                .not_null()
                                .default(false),
                        )
                        .to_owned(),
                )
                .await?;
            manager
                .alter_table(
                    Table::alter()
                        .table(Pastes::Table)
                        .add_column(ColumnDef::new(Pastes::ContentNonce).binary().null())
                        .to_owned(),
                )
                .await?;
            manager
                .alter_table(
                    Table::alter()
                        .table(Accounts::Table)
                        .add_column(
                            ColumnDef::new(Accounts::Revision)
                                .big_integer()
                                .not_null()
                                .default(-1),
                        )
                        .to_owned(),
                )
                .await
        }

        async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
            require_empty_storage(manager).await?;
            manager
                .alter_table(
                    Table::alter()
                        .table(Accounts::Table)
                        .drop_column(Accounts::Revision)
                        .to_owned(),
                )
                .await?;
            manager
                .alter_table(
                    Table::alter()
                        .table(Pastes::Table)
                        .drop_column(Pastes::ContentNonce)
                        .to_owned(),
                )
                .await?;
            manager
                .alter_table(
                    Table::alter()
                        .table(Pastes::Table)
                        .drop_column(Pastes::StorageReconciled)
                        .to_owned(),
                )
                .await
        }
    }
}

mod m20261228_000008_encrypted_bundle_metadata {
    use super::*;

    pub struct Migration;

    impl MigrationName for Migration {
        fn name(&self) -> &str {
            "m20261228_000008_encrypted_bundle_metadata"
        }
    }

    #[async_trait::async_trait]
    impl MigrationTrait for Migration {
        fn use_transaction(&self) -> Option<bool> {
            Some(true)
        }

        async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
            manager
                .alter_table(
                    Table::alter()
                        .table(Pastes::Table)
                        .add_column(ColumnDef::new(Pastes::EncryptedMetadata).binary().null())
                        .to_owned(),
                )
                .await?;
            manager
                .alter_table(
                    Table::alter()
                        .table(Pastes::Table)
                        .add_column(ColumnDef::new(Pastes::ExpectedSize).big_integer().null())
                        .to_owned(),
                )
                .await
        }

        async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
            require_empty_storage(manager).await?;
            manager
                .alter_table(
                    Table::alter()
                        .table(Pastes::Table)
                        .drop_column(Pastes::ExpectedSize)
                        .to_owned(),
                )
                .await?;
            manager
                .alter_table(
                    Table::alter()
                        .table(Pastes::Table)
                        .drop_column(Pastes::EncryptedMetadata)
                        .to_owned(),
                )
                .await
        }
    }
}

mod m20261229_000009_multi_recipient {
    use super::*;

    pub struct Migration;

    impl MigrationName for Migration {
        fn name(&self) -> &str {
            "m20261229_000009_multi_recipient"
        }
    }

    #[async_trait::async_trait]
    impl MigrationTrait for Migration {
        fn use_transaction(&self) -> Option<bool> {
            Some(true)
        }

        async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
            manager
                .create_table(
                    Table::create()
                        .table(PasteMultiRecipients::Table)
                        .if_not_exists()
                        .col(
                            ColumnDef::new(PasteMultiRecipients::PasteUid)
                                .string()
                                .not_null(),
                        )
                        .col(
                            ColumnDef::new(PasteMultiRecipients::RecipientKid)
                                .binary()
                                .not_null(),
                        )
                        .col(
                            ColumnDef::new(PasteMultiRecipients::RecipientPub)
                                .binary()
                                .not_null(),
                        )
                        .col(
                            ColumnDef::new(PasteMultiRecipients::EphemeralPub)
                                .binary()
                                .not_null(),
                        )
                        .col(
                            ColumnDef::new(PasteMultiRecipients::Nonce)
                                .binary()
                                .not_null(),
                        )
                        .col(
                            ColumnDef::new(PasteMultiRecipients::SealedCek)
                                .binary()
                                .not_null(),
                        )
                        .col(
                            ColumnDef::new(PasteMultiRecipients::XwingCiphertext)
                                .binary()
                                .not_null(),
                        )
                        .primary_key(
                            Index::create()
                                .col(PasteMultiRecipients::PasteUid)
                                .col(PasteMultiRecipients::RecipientKid),
                        )
                        .to_owned(),
                )
                .await
        }

        async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
            require_empty_storage(manager).await?;
            manager
                .drop_table(Table::drop().table(PasteMultiRecipients::Table).to_owned())
                .await
        }
    }
}

#[derive(Iden)]
enum Pastes {
    Table,
    Uid,
    Id,
    Version,
    TryCount,
    ExpirationTimestamp,
    DataType,
    Filename,
    ContentType,
    TotalChunks,
    ReceivedChunks,
    AllowDownload,
    BurnAfterRead,
    RecipientPub,
    RecipientKid,
    BurnReceiptHash,
    Burned,
    UploadTokenHash,
    State,
    StorageReconciled,
    ContentNonce,
    EncryptedMetadata,
    ExpectedSize,
}
#[derive(Iden)]
enum PasteCredentials {
    Table,
    PasteId,
    PasteUid,
    Salt,
    PasswordHash,
    WrapNonce,
    WrappedKey,
}
#[derive(Iden)]
enum PasteRecipients {
    Table,
    PasteId,
    PasteUid,
    RecipientKid,
    EphemeralPub,
    Nonce,
    SealedCek,
    XwingCiphertext,
}
#[derive(Iden)]
enum PasteChunks {
    Table,
    PasteId,
    PasteUid,
    ChunkIndex,
    ChunkLen,
}
#[derive(Iden)]
enum RecipientInbox {
    Table,
    RecipientKid,
    PasteId,
    PasteUid,
    Listing,
}
#[derive(Iden)]
enum Accounts {
    Table,
    Kid,
    Pubkey,
    Name,
    CreatedAt,
    XwingPubkey,
    Verified,
    Revision,
}
#[derive(Iden)]
enum Stats {
    Table,
    Key,
    Value,
}
#[derive(Iden)]
enum AppState {
    Table,
    Key,
    Value,
}

#[derive(Iden)]
enum PasteMultiRecipients {
    Table,
    PasteUid,
    RecipientKid,
    RecipientPub,
    EphemeralPub,
    Nonce,
    SealedCek,
    XwingCiphertext,
}
